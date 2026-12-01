# RCrm — Encrypted Media Library Browser

## Architecture

```
┌──────────────────────────────────────────┐
│  Flutter GUI (rcrm-gui)                  │
│  • VideoCard: poster + hover preview     │
│  • ImageCard: AuthImage (auth header)     │
│  • VideoPlayer: media_kit (libmpv)        │
│  • ImageViewer: zoomable page + filmstrip │
│  • Info sheet: EXIF / track metadata      │
│  • Setup: mount, password, server launch  │
├──────────────────────────────────────────┤
│  dart:ffi → rcrm-flutter-bridge          │
│  • start/stop server (global singleton)   │
│  • folder encrypt/decrypt                 │
│  • WebP thumbnails (RGBA or encoded image)│
│  • media metadata (EXIF / track, nom-exif)│
│  • AVIF/JXL/HEIC software decode *        │
│  • QR generate/scan + TV cast cert        │
├──────────────────────────────────────────┤
│  Rust Server (rcrm-server)                │
│  • Read-only WebDAV + FTP/FTPS            │
│  • HTTP Basic Auth + BLAKE2s-256 hashing  │
│  • TLS (rustls + self-signed cert)        │
│  • per-connection OS threads              │
├──────────────────────────────────────────┤
│  Rust Core (rcrm-core)                    │
│  • ChaCha20 stream cipher                 │
│  • Argon2id key derivation                │
│  • ProjectedFile (read-only decryption)   │
│  • LockedKey (mlock/VirtualLock memory)   │
└──────────────────────────────────────────┘

* mobile only (`mobile-decode` Cargo feature; desktop uses Flutter's engine)
```

## Project Structure

```
crates/
├── rcrm-core/          Encryption engine + file projection
├── rcrm-server/        WebDAV + FTP server, thread-per-connection
├── rcrm-flutter-bridge/ C-ABI FFI shim (cdylib)
│   └── src/
│       ├── avif/       AVIF decode (ISOBMFF + rav1d)     ─┐
│       ├── jxl/        JXL decode (jxl-rs)                ├ mobile-decode
│       ├── heic/       HEIC/HEIF decode (heic crate)     ─┘
│       ├── decode.rs   DecodeBuf + shared downscaling
│       ├── webp.rs     WebP encoding (zenwebp)
│       ├── metadata.rs EXIF / track parsing (nom-exif)
│       ├── qr_gen.rs   QR encode (zxing-cpp) → WebP
│       ├── qr_scan.rs  QR decode (zxing-cpp)
│       └── server.rs   Server lifecycle for the app
└── rcrm-gui/           Flutter application
    ├── lib/
    │   ├── ffi/         dart:ffi bindings
    │   ├── models/      MediaItem, Album, ServerConfig
    │   ├── providers/   Riverpod state management
    │   ├── screens/     Home, Videos, Images, Player, Viewer, Settings
    │   ├── services/    WebDavClient, native_bytes, thumbnail/metadata services
    │   └── widgets/     VideoCard, ImageCard, player chrome, info sheet
    └── test/            Dart tests
src/                     CLI binary (crypt/serve subcommands)
scripts/                 Build scripts (all platforms)
tests/                   Rust integration tests
docs/                    Documentation
```

## Data Flow

### Scan & Browse

```
Flutter startup → ServerNotifier.start()
  → RustBridge.startWebDavServer() → Rust server thread
  → Ping retry (3×200ms) → OPTIONS check
  → MediaLibrary.scanAll() → WebDAV PROPFIND recursion
    → XML multistatus 207 → MediaItem[] + Album[]
  → Riverpod state → Screen rebuilds
```

#### Password verification & I/O strategy

The four callers (CLI `serve`, the Flutter bridge `start()`, the example and
the perf probe) all use the single `rcrm_core::verify_files` pass. It opens
each encrypted file and checks its header against the keyring, classifying
each result as `verified`, `locked` (wrong key — retry with another password)
or `io_failed` (real I/O error — **never** an excuse to ask for another
password). The CLI warns and drops them; the bridge keeps them in a separate
set, excludes them from the locked count, and re-verifies them on the next
attempt so a transient error can recover.

Before verification, `ScanStrategy::detect_for_paths(paths)` picks one I/O
shape for the whole library: **Sequential** on a spinning disk (single reader,
files sorted by inode on Unix / NTFS MFT record on Windows so the head moves
forward), **Parallel** on flash (bounded worker pool). Detection is
path-aware (a Windows library on a spinning `D:` is not judged by the SSD
`C:`), conservative on unknown volumes, and can be overridden with
`RCRM_SEQUENTIAL_SCAN=1|0` for containers/virtual disks that misreport.
`sort_by_physical_order` runs **once**, when the locked set is first built —
not once per password attempt.

A single failed PROPFIND during a library scan skips only that subtree; the
rest of the library still renders and `MediaLibrary.failedLists` records how
many folders were unavailable.

### Auth Flow

```
Server start → generate random user:pass
  → store in Rust singleton
  → Dart reads via rcrm_get_auth_credentials()
  → sharedAuthHeaderProvider holds Authorization header
  → All HTTP requests use header (never embedded in URL)
    → WebDavClient: .setHeader('Authorization')
    → AuthImage ImageProvider: header in ImageStreamCompleter
    → libmpv poster render: http-header-fields "Authorization: Basic ..."
```

### Media URL Encoding

`MediaItem.path` is the **decoded** WebDAV path (what the UI, the cast protocol
and status comparisons show). `MediaItem.url` is the canonical fetch URL, and
`utils/media_url.dart` is the one place it is built.

The PROPFIND `href` is decoded exactly once with `Uri.decodeFull`; when the URL
is built, every path segment is encoded with `Uri.encodeComponent`:

- `Uri.encodeFull` leaves `#`, `?`, `&` and `+` unencoded, so those names would
  split the URL into a fragment/query;
- `Uri.pathSegments` decodes first and would turn a literal `%20` in a file name
  back into a space, losing the distinction from a file named with a real space.

Every fetch path (Dart `HttpClient`, media_kit/libmpv playback, the libmpv poster
render, the cast proxy) parses the URL once and never re-encodes it. A file literally named
`foo%20bar.wmv` travels as `foo%2520bar.wmv` and survives one server-side
decode; a file named `foo bar.wmv` travels as `foo%20bar.wmv`.

### Video Playback

```
Video tab: two arrangements of ONE list, chosen by `videoClassification`
('none' = the flat grid/list above, the default; 'folder' | 'format' = grouped)
  → the groups are DERIVED, not stored: `videoFoldersProvider` calls the same
    `MediaLibrary.buildAlbums` the photo tab's albums use, with the video tab's
    own classification passed in — so switching arrangements costs no re-scan and
    cannot regroup the photo tab
  → a group opens into its own videos (`video_screen.dart`); Esc, the header's
    back, and the system back key all return to the group list — the key is a
    step out of the tab's SUB-VIEW before it is a step out of the tab, so
    `home_screen` (which owns tab switching and the double-back exit guard)
    defers to the flag the tab publishes: `videoFolderOpenProvider` here, the
    photo tab's `imageAlbumOpenProvider` for an open album
  → the photo tab answers `none` the same way: `ImageScreen` shows every image in
    one flat grid rather than opening its old single "All Images" album
VideoCard tap → Navigator.push(video_player_screen)
  → Player.create() in addPostFrameCallback
  → Media(url, httpHeaders: {Authorization: ...})
  → media_kit (libmpv) plays
  → Custom controls overlay (2s idle fade): a scrub bar with no thumb at rest that
    grows under the pointer (and shows the time under it), a tap-to-swap
    elapsed/remaining readout, and a settings panel carrying the mode, the facts
    the player reported about the file, and the keyboard map
  → a stall longer than 300ms raises a spinner over the picture (media_kit reports
    `buffering` for the frames a seek spends refilling, so the grace is what keeps
    it from firing at something that was never a wait)
  → a failed open is not a forever spinner: `stream.error`, the ffmpeg `http:`
    log while the open is still waiting for its first frame, and a 20s watchdog
    all become `PlayerPlaybackError` (Retry / Back). `PlaybackOpenGuard` keeps a
    generation per open, so a stale watchdog or error cannot cover the file that
    replaced it; a late first frame withdraws a timeout but never a decode error
  → Jump (the transport bar's prev/next): open the other video IN the player
    that is already playing (`_playInPlace`) — no new route, so fullscreen,
    picture-in-picture with its dragged geometry, the scroll position behind it,
    the rate, the volume, the screen brightness and the chrome's visibility are
    all untouched by construction; a forward step also pushes the video being
    left onto the jump stack (providers/video_jump_stack.dart, capped at the
    `video_jump_history_limit` setting)
  → Back: pop that stack and play the entry as a ROUTE step, so it carries the
    platform's back-direction transition (that transition is what makes Back a
    different gesture from the transport's prev, which reaches the same video
    with nothing on screen moving); an empty stack leaves the player
  → Related list (utils/related_videos.dart) excludes the stack's entries
  → end of file in `Loop All` or `Shuffle` (utils/player_playback_mode.dart,
    the transport bar's mode chip): the next video is OFFERED (an up-next card,
    8s, refusable) instead of taken — Loop All offers the list's top row,
    Shuffle a uniform draw over it (utils/shuffle_next.dart) — and the card's
    ring and its countdown are one controller, so the time it shows is the time
    it waits
  → Player.stop() before Navigator.pop — a route the player REPLACES is stopped
    and disposed by its own `dispose()`, i.e. once its transition has finished,
    which is what keeps its last frame on screen instead of blanking it
```

#### The end of a file (the app's own state, because media_kit cannot report it)

Three media_kit facts, all in `media_kit-1.2.6/lib/src/player/native/player/real.dart`,
force the app to remember the ending itself — and it is kept as ONE immutable
value, `PlayerEof` (`utils/player_eof.dart`), not as a flag beside the screen:

| what media_kit does | what it costs the app |
|---|---|
| `eof-reached=1` writes `playing: false, completed: true`; there is **no handler for `eof-reached` returning to 0**, `seek()` touches neither, and only `stop()` and `play()` write them otherwise | `playing: false` is written once and never undone, so the app cannot learn from the player that a file is live again — hence `_playing` (every "is it playing" decision reads it, not `state.playing`) and `_resumeAfterTakeBack`, which un-pauses. A take-back does **not** call `p.play()`: `completed` is cleared only by `stop()`/`START_FILE`, so it is still true and `play()` takes its "the playlist ended, play it again" branch (`real.dart:373`) and seeks to **0**. Un-pausing and restarting are different things, and only the first is wanted. |
| media_kit runs mpv with **`--keep-open=yes`**, so a finished file is left **paused on its last frame** | dragging the bar back moves `time-pos` and nothing else: the picture froze on the frame it was dragged to, and the toggle could not shift it (a press went to `pause()`, the next to `play()` → seek 0). This is measured, not read: the position stream cannot distinguish a seek that resumes from one that only moves a number on a paused core, so the resume is an explicit action. |
| `stop()` publishes `completed: **false**` (with `playing: false`, `position: 0`, `duration: 0`, an empty `VideoParams`) and **`open()` calls `stop()` internally** | the completion handler must check the VALUE. `listen((_) …)` ran the end-of-video logic for a file merely *starting*; only the race between the screen's un-awaited `open()` and `play()` kept it quiet (`play()` publishes `playing: true` optimistically, so `hasBeenPlaying` can already be true when `open()`'s `stop()` lands). |
| `START_FILE` forces `buffering: true` **ungated**, while `playing`/`completed` on that same event are gated by `isPlayingStateChangeAllowed` | the stall timer is the one thing that is not gated, so it is suppressed on a finished file: nothing is loading there, and a spinner over the last frame claims "working on it" about nothing. |

`PlayerEof` is a value class, not a set of predicates: `ended()` is the only way
in, `seeked(target:, current:)` the only way a seek can move it, and a seek that
changes nothing returns **the same instance** — so the screen asks `next == _eof`
instead of keeping a second copy of the truth. It is read twice: as the completion
handler's **latch** (`finished` — mpv reports the end again after every take-back,
and `loopOne` re-enters the same file immediately, so a second pass used to seek a
video the viewer had just dragged back to 0) and by the stall timer. A take-back
is decided by the **seek this screen issued**, never reconstructed from the
position reports — that was the first version, and it shipped two bugs: holding
the right arrow key seeks PAST the end (the cached `state.position` is stale,
because the file is paused at its last frame), mpv clamps the result, and a clamp
reads as a backwards move, which withdrew the up-next offer and un-paused a file
that immediately reached eof again — a frozen picture with the transport claiming
"playing". All four seek paths (bar scrub, horizontal swipe, PiP drag, arrow keys)
go through `_seekTo` for the same reason the keyboard toggle shares
`_togglePlayPause`: one entry point, so the direction is known exactly.
`PlayerEof.takeBackEpsilon` (200ms) keeps a settling hand from counting — the
scrub bar re-seeks continuously, and a target a few milliseconds behind the
reported position is not a decision. A take-back withdraws the offer
(`_clearUpNext`, what the ✕ does) and un-pauses. Pressing **play** on a finished
file withdraws the offer too, because media_kit reads that gesture as "the
playlist ended, play it again" and restarts this one from 0; that is a coherent
answer, and the card was
the alternative the viewer was already being offered. Known limitation, pre-existing
and not reachable only through this change: `state.completed` can never be cleared
without unloading the file, so a **pause then play** after any ending restarts at
0 instead of resuming. The only way past it is driving mpv's `pause` property
through `NativePlayer.setProperty`, which is a bigger step than this change.

`loopOne` drops the latch before it seeks (kept, it would sit over the whole loop
and swallow the next ending), and
`_playInPlace` drops it for a switch.

### Storage Access (Android)

```
Every other flow here assumes the local server can OPEN the chosen folders by
their real paths — which is a permission, and on Android it is three different
permissions depending on the version.

library_setup_screen / settings_screen → StorageAccess.watch() + refresh()
  → MethodChannel 'rcrm/storage' → StorageAccessChannel (Kotlin, `MainActivity`)
  → API >= 30 (11+): Environment.isExternalStorageManager(); action "settings"
      — MANAGE_EXTERNAL_STORAGE is an APP-OP: declaring it grants nothing, there
        is no runtime dialog, and the ask is the system settings screen
        (ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, then the all-files screen,
        then the app's details page — the platform documents that the first two
        may not exist on a given device)
  → API 23..29 (6-10): READ_EXTERNAL_STORAGE; action "dialog"
      — Android 10 additionally needs `android:requestLegacyExternalStorage`
        (scoped storage is the default there and all-files access does not exist
        yet); a refusal Android will not repeat sends the user to the app's own
        settings page instead of a dialog that would be auto-denied
  → API < 23: granted at install. Nothing to ask, and nothing offered
  → the answer is RE-READ ON EVERY RESUME. The settings screen belongs to another
    app, the platform sends no result for it, so coming back to the foreground is
    the only signal — `request` starts the flow and returns immediately rather
    than holding a MethodChannel.Result across the trip (which would pin a dead
    Activity)
  → one notifier (`StorageAccess.state`) feeds both surfaces: the setup screen's
    ask card (the app is unusable without it) and the Settings → Server row
  → the wording is a pure function of the reported status (`storageAccessCopy`),
    so it can only ever say what the Android version in front of the user will
    really do; the row uses its one-line `note`, the card its full `body`
```

### System Volume (mobile)

```
The player has always scaled its own gain (`Player.setVolume`), which is what a
desktop app does: the OS mixer is the user's business and the app's slider is a
second, app-local volume stacked on top of it. A PHONE is the other way round —
its hardware keys, its volume panel and every other media app move ONE stream —
so on mobile the player's volume control moves the device's instead, and the
player itself is pinned wide open. There is only one number, so the two cannot
disagree.

Settings → Display → System Volume (mobile only; ON by default on mobile, OFF
and not offered on desktop — `useSystemVolumeDefault`)
  → video_player_screen._seedVolume (at player open):
      read the stream → the bar STARTS at the phone's current level, never at a
      remembered app volume (that is what "bound to the system" means), and the
      read is taken again before binding so the level is the one NOW
  → the whole decision is one value: `utils/player_volume.dart` (`PlayerVolume`)
    holds which volume the screen drives, the level the bar shows and the last
    level the device was AUDIBLE at, and every transition is pure — the screen
    cannot be mounted in a test (its first frame builds a real media_kit
    `Player`), and the two defects review found in its routing were both in
    exactly that state:
      · the audible memory starts at 0 — and the level a session is SEEDED with
        counts as audible — so an unmute on a session that opened with the phone
        already silent (or on the app's own stored level) reaches the device's
        own last level instead of jumping to full scale
      · the seed path runs twice (what was already known, then the platform's
        answer) and the second pass only CONFIRMS the decision: its reading was
        already in flight when a volume-key press in the opening moments arrived
        as a push, and re-adopting its level would rewind the bar to a level the
        phone is no longer at
      · the device's answer is applied to the bar EXPLICITLY, not only through
        `SystemVolume.state`: a quantised reply can equal the reading the
        notifier already holds, and an unchanged `ValueNotifier` notifies nobody
      · a reading that says the output has become FIXED (an HDMI/USB sink
        appearing mid-session) hands the volume back to the app at the level on
        screen — the same refusal the seed makes, on the runtime path
  → every volume path (slider, wheel, arrow keys, swipe, gesture chip, mute)
    goes through the screen's one `_setVolume`:
      bound   → SystemVolume.setPercent → MethodChannel 'rcrm/volume'
                → Android: AudioManager.setStreamVolume(STREAM_MUSIC, index, 0)
                  (no FLAG_SHOW_UI: the app's own bar is the readout)
                → iOS: the UISlider inside an offscreen MPVolumeView
                → the reply is where the stream LANDED, and it is what the bar
                  shows: a 15-step phone cannot be at 43%, only at 6/15 = 40%
                → a request for a step the app has ALREADY asked for (or the
                  device has confirmed) is not sent: a drag repeats it on most
                  frames, and the confirmation is a round trip away — while a
                  MUTED stream is always written, because the write is what
                  clears the mute
                → a level that is not a number is refused at the entry point:
                  a gesture area with no height yet produces one, and `clamp`
                  passes NaN through while `round()` throws on it
      unbound → Player.setVolume (the app's own gain, persisted as before)
  → a change made ANYWHERE ELSE reaches the bar too: the platform pushes
    `onChanged` on the same channel
      (Android: TWO mechanisms, because neither is promised — a runtime
       receiver for the @hide broadcast android.media.VOLUME_CHANGED_ACTION,
       filtered to STREAM_MUSIC, AND a ContentObserver on Settings.System
       filtered to volume keys, since the app writes SCREEN_BRIGHTNESS per
       frame during a brightness swipe; both collapse into one push. iOS: KVO
       on AVAudioSession.outputVolume)
  → the arithmetic lives in ONE place, `services/system_volume.dart`, as pure
    functions the platform never sees: the platform answers with raw stream
    numbers (`index`, `min`, `max`) and applies an index, so the percentage
    both directions agree on — including the quantisation — is unit-tested
    rather than re-implemented per platform
  → binding needs four things at once (`shouldBindSystemVolume`): a mobile
    platform, the setting, a reading, and an output that is not fixed-volume
    (`isVolumeFixed` on Android; on iOS there is no such call, so the app reports
    "fixed" when its own `MPVolumeView` yields no slider — a route with no volume
    control, where the failure is asymmetric: a wrong "fixed" costs the binding,
    a wrong "settable" would cost the user every volume control there is).
    Without all four the player keeps its own volume rather than showing a
    slider that cannot act — and the Settings row's subtitle is a pure function
    of the switch, whether a reading exists and that `fixed` flag, so it says
    which of the three it is looking at rather than promising device control the
    player will not perform
  → iOS reads through the SAME control it writes through (the volume view's
    slider, falling back to `AVAudioSession.outputVolume` only when there is no
    slider): `outputVolume` is only meaningful on an ACTIVE session, and this app
    must not force one (activating it interrupts whatever else is playing, and a
    video that has not started yet has no session of its own)
```

### Fullscreen Orientation (mobile)

```
A strategy, not a switch (`utils/player_orientation.dart`, five values, four
policies in the panel), applied to the fullscreen player only.

settings panel → settings_provider.playerOrientation → video_player_screen
  ._applyOrientation(), called when fullscreen changes, when the strategy
  changes, when the video's own shape ARRIVES (stream.videoParams — a shape that
  is still unknown is not news, see below), and on the way out of the player
  (`_releaseOrientation`, which is not the same call -- the exit restores the
  chrome while `fullscreen` is still true)

  fit      → [landscapeLeft, landscapeRight] / [portraitUp, portraitDown]
             (Android: USER_LANDSCAPE / USER_PORTRAIT -- the axis is locked,
             the sensor still picks which way up it is). Unknown shape forces
             NOTHING: the old code guessed landscape here and never re-applied
             it, which is how a portrait video stayed locked landscape
  system   → all four (Android: FULL_USER, "Respect the user's sensor-based
             rotation preference")
  device   → the mask above AND MethodChannel 'rcrm/orientation' → "follow",
             which is the one request no list of DeviceOrientation can make, on
             either platform:
               Android: Activity.requestedOrientation =
                 SCREEN_ORIENTATION_FULL_SENSOR ("Ignores user's setting to turn
                 off sensor-based rotation"); the embedding's table maps all four
                 to FULL_USER, the lock-RESPECTING one, which is why the channel
                 exists at all
               iOS: UIDevice.orientationDidChangeNotification (the HARDWARE
                 posture, unaffected by the rotation lock) → an explicit geometry
                 request: requestGeometryUpdate on iOS 16+, the
                 setValue(_:forKey:"orientation") + attemptRotationToDeviceOrientation
                 pair before that. landscapeLeft/Right are INVERTED here, as every
                 iOS app reading this sensor has to
             ORDER: going in, the mask is sent first on iOS (a geometry request
             has to be allowed by the supported mask). On Android a Follow
             request writes NO mask: the all-four list is FULL_USER, the
             lock-RESPECTING value, so writing it first makes the screen obey the
             system's rotation for the instant before FULL_SENSOR lands — the
             "system, then back to the phone" flash on every video change under
             Follow. FULL_SENSOR already allows every orientation, so the channel
             call is the whole policy there — unless it cannot be delivered (no
             native half, a channel error), in which case the all-four mask is
             written as the fallback instead of leaving a previous narrower mask
             in force. Coming out, the sensor stops first,
             then the mask; "release" also stops the iOS observers on every other
             strategy, because a sensor that kept forcing a geometry would fight
             the mask
  portrait → [portraitUp, portraitDown]      (USER_PORTRAIT)
  landscape→ [landscapeLeft, landscapeRight] (USER_LANDSCAPE)
  (not fullscreen) → all four: the app's own default, and what the library
             lives in again after the player is left

ONE ROTATION PER VIDEO CHANGE, not two. A switch (the transport bar, the Related
list, auto-advance — all `_playInPlace`) is a moment with no size: mpv has the new
file loading and no track open yet, so the player reports 0x0. That report used to
count as news, and the "ask for everything" answer released the fitted lock — off
the axis the screen was on, to wherever the system's own preference points — for
the request that then took it back when the real shape landed. So every video
change rotated twice, and between two same-shaped videos the two rotations
cancelled out and still cost the viewer a jump.

The fix is one record, one latch, and one rule. `OrientationRequest.fittedShape`
is the shape a request locks the axis to, and null for every request that locks
nothing (out of fullscreen, the three strategies that do not read the video, a
shape nobody knows yet). The screen keeps the last request's `fittedShape` in a
`PlayerOrientationSession` (`utils/player_orientation.dart`), whose `record` is the
single writer — so the record cannot drift from the mask the platform holds — and
`orientationRequestFor` HOLDS it while the shape is unknown: the answer to "which
way up" a moment before the player could say is the way up it is already at. Only
the shape that actually arrives changes the mask, so a switch now costs one
rotation (different shape) or none (same shape). Entering fullscreen with nothing
locked yet still forces nothing, which is the case the original "unknown =
landscape" guess broke. A route step to another video (`_go`) hands the lock
over as `startLockedShape`, and deliberately does not release the
mask on its way out — so the platform is still holding it when the replacement
mounts.

Only `fill` reads the video, so a shape report is not news for `system`,
`device` or the two locks. That is not only about avoiding a redundant write:
re-applying Follow on a shape report used to write the lock-respecting mask
before the sensor request on Android, which is the flash this section's ORDER
note records. A Follow screen applies the strategy when it is chosen or entered
and then leaves it alone while the same video plays.

The session also carries the exit's RELEASE LATCH, and that is what keeps a lock
from outliving the player. `_releaseOrientation` runs at the START of an exit,
while `fullscreen` is still true and the player is still alive, and two writers
outlive it: `stream.videoParams` stays subscribed for the whole pop (only a route
step cancels it). A report applying the strategy after the release puts the
video's axis back on top of the library's mask. The equality test alone protected only `fit`, whose record is the video's
shape; an explicit Portrait lock records NO shape, so every report looked like
news, and the one arriving during the pop re-applied portrait AFTER the release —
the library arrived portrait-locked. The latch silences every writer for every
strategy, `_applyOrientation` additionally refuses while a route step or a pop
owns the screen, and entering fullscreen again re-arms it (the only way back, for
a cancelled exit). The release also CLEARS the record: the mask it just wrote is
the app's default all-four, so there is no fitted shape in force to hold, and a
re-entered fullscreen then asks afresh instead of holding the pre-exit video's
axis while the player reports no size. A player that STARTS fullscreen applies
once in its post-frame callback, because no `_setFullscreen` call does it for it.

The old `auto_rotate` boolean is still READ once (`getPlayerOrientation`): `true`
meant `device` (and silently got `system`), `false` meant `fit`.
```

### Screen Awake in the Fullscreen Player (mobile)

```
settings panel → settings_provider.playerKeepScreenOn (default ON)
  → video_player_screen._applyKeepScreenOn(), called when fullscreen changes,
    when the switch changes, when playback starts/stops, when the player is
    created, and on the way out
  → services/screen_wakelock.dart → wakelock_plus
  → FLAG_KEEP_SCREEN_ON (Android window) / isIdleTimerDisabled (iOS)

The rule is pure and tested (utils/keep_screen_on.dart):
  mobile && playing && (!fullscreen || enabled)

The switch is shown only while the player is fullscreen, and it governs only a
PLAYING fullscreen video: ON holds the screen while the file rolls, OFF hands it
to the system timeout even then. A paused video is never held -- once the viewer
stops, the system's own timeout is the right answer -- and a windowed player
keeps the pre-existing behaviour (awake while playing, asleep when paused).
Desktop is not part of this policy and is not offered the row.
```

The player's own `Video` widgets pass `wakelock: false` on mobile, and the
video card's preview passes it everywhere, so `screen_wakelock` is the ONE
writer of the flag. The engine cannot be left in charge: its only public
control, `Video(wakelock:)`, follows `playing` (on while the file rolls, off on
pause and on dispose), so it cannot honour a switch that turns a PLAYING
fullscreen video off; it is read only in `initState`, so a live switch could not
change it without remounting the picture. Worse, its wakelock is held through a
PROCESS-WIDE static count whose zero calls `WakelockPlus.disable()` -- a preview
clip ending beside the player would clear this service's hold while it is still
playing. The other `Video`s in the app (the cast receiver, a live photo) keep
the engine's behaviour because they live on their own routes/tabs and are not
mounted beside a player; any future one that can be must opt out too.

The package is the same `wakelock_plus` that `media_kit_video` already ships;
declaring it in `pubspec.yaml` is only because this file imports it directly.
It is the one platform flag with one owner, not a second mechanism.

The flag is turned off at the START of an exit (`_restoreExitChrome`, beside
`_releaseOrientation`), so the library does not arrive under a fullscreen
player's lock. A jump (`_go`) deliberately does not release it: the
replacement player applies its own answer, exactly as the orientation hand-over
works -- and a switch to a video with the setting off does turn it off.

### Thumbnail Pipeline

> The on-disk `ThumbCache` (mobile by default) is **managed, not evicted**:
> `ThumbCache.manage()` scores every entry — last use (weight 3), generation time
> (weight 1) and size (weight −2), each normalised by the median of this cache —
> and cuts cold / warm / fresh at the TWO LARGEST GAPS in that score order, when
> they are significant against the cache's own median gap (a cache with no shape
> keeps equal thirds), so the coldest third of this cache is cold whatever its
> calendar ages are. Auto trim then spends the lowest-scoring first, only until the
> target is met. The access record is
> a separate log (`<base>/._thumbs_used`, written on a cache hit, throttled),
> because the file's mtime IS the generation time and a read must not rewrite it.
> Nothing is asserted from outside, so a thumbnail generated three years ago and
> opened yesterday outranks one generated last week that nobody has opened, and
> the same rule is right for a library scanned weekly and one opened twice a year.
> The rule is pure (`utils/thumb_cache_policy.dart`); the settings row has one
> entry point (`ThumbCacheDialog`) whose tier rows show size and age in words and
> delete their own tier whole. **Nothing prunes on its own**: `write`
> only writes, and the cache grows until the user opens the cache row: each tier
> row deletes its own tier whole, and Auto trim spends the coldest entries down to
> the target set in that same dialog (platform default 96 MB mobile / 512 MB
> desktop).

Video posters (one renderer, one queue — `services/thumbnail_service.dart`):

```
VideoCard.initState()
  → addPostFrameCallback → _loadPoster()
    → ThumbnailService.generatePoster(url)
      → In-flight dedup: same URL concurrent → reuse Completer
      → queue: at most ItemCacheLimit.videoPosterConcurrency jobs (1 / 4)
      → LibMpvPoster.generate → rcrm_generate_poster_async (Rust thread),
        on EVERY platform (iOS opens media_kit's embedded Mpv.framework):
          → mpv_create/initialize + render context (MPV_RENDER_API_TYPE_SW)
          → loadfile → seek (keyframe-first on large sources) per candidate
          → render the target-sized BGR0 frame into Rust memory
          → opaque alpha + luma blank test + WebP encode, in place
          → WebpBuf* back through a NativeCallable (no pixels in Dart)
      → LRU cache (max 32 mobile / 512 desktop) + ThumbCache when enabled
      → return bytes
```

One rule around that queue decides whether a card ever gets its answer, and it has
bitten:

* **The gate is for the STEP, not for the session.** `PosterQuietRoute` closes
  it before its page builds and releases it when that route's own entrance
  finishes — `didPush()`'s `TickerFuture`, not an `animation` status listener,
  because the route's `animation` is an unparented `ProxyAnimation` around
  install time that reports `completed`/`forward` before the entrance has started
  (measured). Keeping it shut until the route was disposed starved the route's
  OWN UI: the Related list and the end card are part of it, so every uncached
  related video spun until the player closed, and the same tiles came back on the
  next open because they had never been generated. **One release per route**: the
  gate is a depth count, and a jump's `pushReplacement` installs the incoming
  route before disposing the outgoing one, so an unconditional `resume()` in
  `dispose()` opened the gate for the route that was still entering. A job that
  is already running is NOT interrupted: libmpv shares no lock with the playback
  player, so only new starts are deferred.

A repeat request for a poster that is still QUEUED raises it to the top
(`raisePosterJob`, the poster half of the image gate's `restack`): under a stack
the position is the priority, and a card that re-mounts must not wait where it
was first pushed. A job that is already running is not queued, so that is a
no-op for it.

The poster TILE has its own budget on top (`VideoPoster`,
`kPosterSpinnerBudget` = 20 s): the queue is deep on purpose, so a slow answer is
normal, and "slow" must not be indistinguishable from "wedged". The budget ends
the SPINNER and shows the placeholder; the job keeps running, and a late poster
still replaces the placeholder when it lands. Note for diagnosis: the shell
switches tabs with a `switch` on `_currentIndex` (not an `IndexedStack`), so
Videos → Home → Videos REMOUNTS every card — a wall that "fixes itself after a tab
switch" is a wall whose tiles were waiting on something that never answered.

Image thumbnails (`DiskThumbImage`, when `ThumbCache.enabled`):

```
grid cell → DiskThumbImage(url, width)
  → disk cache hit? decode the cached small WebP (no network, no gate)
  → miss → ImageLoadGate token   ← a LIFO STACK, not a queue: the newest
                                  request is served next (see below)
      → software-decoded format (AVIF/JXL/HEIC) on mobile:
          fetchNativeBytes(url)                    ← socket → NATIVE memory
          → ThumbWebpWorker.generateThumbFromImage ← worker isolate
              → rcrm_generate_thumb_webp_from_image
                 (Rust: decode → downscale → WebP; pixels never enter Dart)
      → anything else, desktop, or bytes Rust would not decode:
          HTTP → Dart bytes → engine decode (targetWidth)
          → toByteData(rawRgba) → ThumbWebpWorker.encodeRgba
              → rcrm_encode_thumb_webp (one copy into native memory)
          (a decoder's refusal is not the network's answer: the engine reads
           files our `heic`/`rav1d`/`jxl-rs` build refuses, so the original is
           fetched again only on this path — otherwise such a file would show in
           the viewer and stay blank in the grid)
  → ThumbCache.write (small WebP only)
```

The gate is a **LIFO stack** (`ImageLoadGate`), not a FIFO queue. The grid pushes
a request as each cell scrolls into the ring, so FIFO served a cold folder from
the top downwards and the picture on screen came last. Releasing a slot hands it
to the TOP. The waiting stack is not capped: its entries are pending tokens, not
decoders, and completing one to "drop" it would let its caller decode outside
the concurrency cap and in request order — FIFO again. A repeat `resolve` for an
image that is still queued calls
`restack`, moving the existing entry to the top instead of pushing a second one
(the work-level dedup in `DiskThumbImage._make` already shares one fetch), which
is what makes scrolling back to a picture work. Pinned by
`test/image_load_gate_test.dart`, including the order the server is actually
asked in.

### Image Display

```
PooledImage(url)                       ImageViewer page
  → AuthImage / DiskThumbImage           → _FullResImageProvider (private cache)
      → software-decoded format (mobile)     → same native-fetch fast path
          fetchNativeBytes → tryDecodeNative   → decode → ui.Image → RawImage
          (compressed bytes never enter Dart)  (RGBA must be copied once into
      → else HTTP → engine codec                Dart: dart:ui builds ui.Image
                                                from Dart buffers only)
```

### Info Sheet (EXIF / track)

```
viewer floating top chrome ⓘ → MediaMetadataService.forUrl(url, kind: image)
  → fetchNativeBytes(url, headBytes: 4 MiB)   ← Range request, native memory
  → rcrm_media_metadata_async (Rust thread, nom-exif)
      → JSON → MediaMetadata (typed model; `parsed` gates absence claims)
  → cache per (url, kind) — successes only, so a failed fetch retries
```

### Library Gestures & Item Menus

```
long-press (touch) / right-click (desktop) on a video or image cell
  → widgets/media_item_menu.dart: showMediaItemMenu(at: the pointer)
      → utils/menu_placement.dart decides the direction before layout
          (48dp rows scaled by the reader's text size + 8dp panel padding;
           downward when it fits, upward when it does not)
      → showSmartMenu (widgets/smart_popup_menu.dart), targetContext: null +
          targetBuilder: the same 112–280dp panel the toolbar menus use, but
          anchored to the POINT — a card context would add the card's height
      → rows: video = play / details / reveal / copy name / copy path
              image = open / details / copy name / copy path
          details → ImageInfoSheet (image) or VideoInfoSheet (track metadata)
          reveal  → video only. videoFoldersProvider is DERIVED, so switching
                     to 'folder' costs no re-scan; the request waits for the
                     next build's folder list before opening the folder
two fingers on a grid or list
  → widgets/two_finger_pinch.dart: a raw Listener (NOT a scale recognizer —
      the grid's vertical drag wins the arena), translucent hit testing
      → reports the cumulative scale from the gesture's first span
      → the scrollable gets NeverScrollableScrollPhysics while pinching
      → utils/library_columns.dart turns the scale into the column count:
          grid: pinchColumnCount (start count / scale, rounded and clamped)
          list: pinchListColumns (two answers only; 20% span change commits)
      → writes imageColumns / videoGridColumns / videoListColumns ('one'|'two')
video list width
  → video_list_columns ('auto' | 'one' | 'two'); auto = two columns from 840dp,
     an explicit Two from 600dp (below that the list stays one column)
  → the two-column list is a GridView with mainAxisExtent 100 (the row's own
     height), never an aspect ratio
```

### Live Photo Playback

```
long-press in the viewer → phaseLivePhoto(url) (HTTP Range / ISOBMFF probe)
  → video payload (Android embedded / Samsung mpvd) fetched over Range
  → LiveMediaServer.instance.register(bytes) → loopback URL in RAM
      → media_kit Player plays http://127.0.0.1:<port>/<128-bit token>
      → released when the player is torn down
  (Apple Live Photos skip the server: the companion .mov is played directly)
```

## Key Design Decisions

### Auth via Header (not URL-embedded)

All HTTP requests use `Authorization: Basic …` header via `sharedAuthHeader`. `AuthImage` replaces all `Image.network`/`NetworkImage`. The libmpv poster render gets it as `http-header-fields`, media_kit as `httpHeaders`. No credentials in URLs.

(Fixed 2026-11: the header used to be dropped into an ffmpeg argv; that backend is gone with the ffmpeg CLI.)

### Zero-copy by construction

Every byte that reaches Rust has to live in native memory, so the pipeline is
built to put it there exactly once:

- `services/native_bytes.dart` streams an HTTP response **straight into a
  Rust-allocated buffer** (`rcrm_alloc_bytes`, sized from `Content-Length`, or a
  fixed head). The naive shape — fetch a Dart `Uint8List`, then copy it — would
  copy the whole payload for nothing. `NativeBytes` carries the matched
  deallocator and an explicit `rustAllocated` flag; allocation and free both
  happen in Rust, so the global allocator can be swapped with no FFI change.
- Decode **takes ownership** of that buffer (freed by Rust when the decode
  ends); the RGBA comes back as native memory Dart reads in place.
- Thumbnails for software-decoded formats never materialise pixels at all: Rust
  decodes, downscales and encodes WebP in one call, and the result is viewed in
  place through a `NativeFinalizer`.
- Metadata takes ownership too — with no capacity parameter at all: the export
  frees exactly `len` bytes, and Dart can only hand over a buffer that was
  allocated that way (`NativeTransfer`), so a partly filled head is refused
  rather than described by a number Rust would have to trust.
- Where a copy is unavoidable it is documented in place: `dart:ui` can only
  build a `ui.Image` from a Dart buffer, so viewer pixels are copied once; the
  engine-decoded thumbnail path copies its RGBA once into the encoder's input.

### Video: media_kit (libmpv)

Primary player on all platforms. Supports all major formats via libmpv. Custom overlay controls auto-show/hide on hover (never while a panel or the speed menu is open), density chosen from the window's shortest side, width budget admits optional controls by priority. `Player.stop()` before navigation, `Player.dispose()` in `dispose()`.

### Posters: libmpv direct (every platform, iOS included)

One pipeline, one renderer. Every build has the `libmpv-poster` feature, and on
every platform media_kit puts a libmpv shared object in the process — on iOS an
embedded, code-signed `Mpv.framework/Mpv` (a real `MH_DYLIB`), which is the
bundle's own signed code and therefore allowed by iOS.

- **libmpv** (Windows, Linux, macOS, Android, iOS) — `rcrm_generate_poster_async`
  (`libmpv_poster.rs`) loads the process's own libmpv, creates a software render
  context, seeks to each candidate position and renders the frame straight into
  a target-sized BGR0 buffer in Rust. The opaque-alpha pass, the blank test and
  the WebP encode read that same buffer; no frame ever enters Dart, and libmpv
  is reused across candidate positions within one job. The client runs with the
  **poster budgets**, not a player's: `demuxer-max-bytes`/`-back-bytes` 4 MiB,
  `cache-on-disk=no`, `network-timeout=5`, `vd-lavc-threads` capped at
  min(cores, 8) (4 on Android; an exact seek is decode-bound — 450 ms vs 270 ms
  on a 1440p sample) — mpv's
  defaults (150 + 50 MiB demux cache, 60 s timeout, auto threads) are sized for
  playback and killed the Android app at the first uncached poster for a large
  video. A stale frame is consumed the render.h way — draw it and
  `report_swap` — because the SW backend's first draw pays a one-time warm-up
  that the frame it keeps would pay anyway: skipping the stale frame measured
  the same job total (2026-11-16), so `MPV_RENDER_PARAM_SKIP_RENDERING` is gone
  along with its dependency on a parameter older libmpv need not support. Three
  measured rules make the
  frame that IS kept the right one: the pre-seek frame is drained before the
  seek; the load's own first frame is waited for before the first seek (it
  otherwise arrives while the seek's frame is decoding, with `time-pos` already
  at the target); and a `REDRAW`/`REPEAT` update — render.h's own flag, from
  `MPV_RENDER_PARAM_NEXT_FRAME_INFO` — is the previous picture, not the
  candidate's, so it is not accepted. Large sources (≥3 MP,
  `KEYFRAME_MIN_PIXELS`) seek `absolute+keyframes` first — one decoded frame
  instead of the whole GOP, 37-46 ms against 102-111 ms on a 1440p sample — and
  fall back to the exact seek when the landing is more than
  `keyframe_tolerance` (15% of the position, 0.5-3 s) early. Smaller sources
  keep the exact seek, where the keyframe win is only 9-14 ms against 17-37 ms.
The renderer uses `utils/poster_frame.dart`'s seek plan (a fraction of the real
length first, 0.0 last), `poster_log.dart`'s diagnostics, and the queue in
`utils/poster_queue.dart` (concurrency cap, in-flight dedup, and the start gate
`PosterQuietRoute` holds through a player route's ENTRANCE — it opens when
that step ends, because the route's own Related list needs posters; see
"The gate is for the STEP, not for the session" above). Zero disk writes:
posters live in RAM, plus the opt-in `ThumbCache`.

> The libmpv path passes `tls-verify=no` for its own fetch, the same scoped
> relaxation the old ffmpeg poster command made: the server's certificate is
> self-signed and the app's pin lives in Dart (`net.dart`), which libmpv cannot
> see. Nothing else in the app relaxes TLS; the player keeps its own settings.

### Images: AuthImage + in-memory cache

All images load through `AuthImage` ImageProvider (or `DiskThumbImage` when the on-disk cache is on). Grid and viewer share identical `ImageProvider` keys for RAM cache reuse. `_FullResImageProvider` (viewer) has its own private `ImageCache` (`ItemCacheLimit.fullResImageCacheMaxBytes`). Flutter global `imageCache` limit set at startup (`ItemCacheLimit.flutterImageCacheMaxBytes`). The viewport transforms only the photo, never the letterbox, and panning is clamped so no drag can reveal empty space.

### Software decode (mobile) vs engine decode (desktop)

Flutter's engine cannot decode AVIF/JXL everywhere, and on desktop (Impeller)
not even HEIC — so mobile builds compile tri-format decoders into the bridge
(`mobile-decode`: `rav1d`, `jxl-rs`, `heic`) and route those formats through
them. Colour handling, downscaling and orientation therefore stay consistent
across the grid, the viewer and the thumbnail cache. Desktop keeps the engine
path and omits the feature (smaller binary, no AGPL/patent-encumbered codecs).

### Live Photo Detection (Pure Dart)

HTTP Range requests for XMP metadata (Apple/Android) or ISOBMFF `mpvd` box (Samsung HEIC). No Rust server changes. `LivePhotoInfo` enum drives badge and play button UI. Playing one no longer writes a temp file: the payload is served from RAM over a loopback-only, token-addressed HTTP server (`LiveMediaServer`), because media_kit's `Media.memory` writes to disk and deletes only on GC.

### Encryption: Partial + Projected

Files smaller than `calibration_amount` (2048 bytes default) are fully encrypted; larger files encrypt only the first N bytes for fast seeking. `ProjectedFile::read_at()` decrypts on-the-fly with ChaCha20 seekable keystream. Cached heads are re-encrypted with ephemeral `SessionKey` (page-locked via `LockedKey`).

### Security

- Loopback-only bind (127.0.0.1) for the media server; the live-photo server binds loopback too and is addressed by a 128-bit random token, and the server credentials are never forwarded to it
- Certificate policy is **pinning, not trust-all**: an untrusted certificate is refused and shown to the user; only that exact SHA-1 is pinned for the session
- Random per-session Basic Auth credentials
- `zeroize::Zeroizing` for plaintext buffers
- One page-locked memory primitive: `rcrm_core::mem::LockedBuffer` (mlock/VirtualLock, `MADV_DONTDUMP` with a process-wide fallback, `MADV_WIPEONFORK`, zeroized on drop). Both derived keys (`LockedKey<N>`, which internally holds it) and the pending password use this one allocator — the hardening cannot drift between them.
- `SessionKey` re-encrypts cached heads in process memory
- No plaintext on disk: thumbnails and posters live in RAM (the opt-in `ThumbCache` stores small WebP thumbnails only), and live-photo payloads are served from RAM
- All `extern "C"` functions have `# Safety` docs; every buffer handed to Rust has one documented owner (see `docs/API_REFERENCE.md`)
- Release builds compile out `server_log!`/`server_error!` (no stderr leaks)
