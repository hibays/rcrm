// screens/cast_remote_screen.dart
// Phone-side remote control screen after successful pairing: browses the
// server media library and sends play/pause/seek/volume commands to the TV.
//
// Responsive: portrait phones get a compact bottom control card; landscape /
// short windows tighten spacing and shrink the transport icons. The seek
// slider updates locally while dragging and sends ONE seek on release.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_smart_dialog/flutter_smart_dialog.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../models/media_item.dart';
import '../providers/server_provider.dart';
import '../providers/settings_provider.dart';
import '../services/cast_protocol.dart';
import '../services/cast_remote.dart';
import '../services/cast_session_store.dart';
import '../services/thumbnail_service.dart';
import '../utils/natural_sort.dart';
import '../utils/format.dart';
import '../widgets/cast_auto_next_panel.dart';
import '../widgets/smart_popup_menu.dart';
import '../widgets/pooled_image.dart';
import '../widgets/video_card.dart';
import 'cast_scan_screen.dart';
import '../config/theme.dart';

class CastRemoteScreen extends ConsumerStatefulWidget {
  final CastRemote remote;
  const CastRemoteScreen({super.key, required this.remote});

  @override
  ConsumerState<CastRemoteScreen> createState() => _State();
}

class _State extends ConsumerState<CastRemoteScreen>
    with WidgetsBindingObserver {
  Timer? _poll;

  /// True while a [/v1/status] poll is awaiting. With a dead/unreachable TV
  /// the underlying socket can hang for the whole connect timeout; without
  /// this guard the 1s periodic timer would stack up overlapping requests
  /// and the transport could stall. Any poll that exceeds 3s is abandoned
  /// and counted as a failure instead.
  bool _pollInFlight = false;

  /// Per-second transport state. Updated by the poll timer WITHOUT a
  /// full-page rebuild: only the status bar and control panel listen to it,
  /// so the media browser (thumbnails) is never rebuilt by polling.
  final _ui = _CastUiState();

  /// Connection health. Low-frequency (changes only on poll failure/recovery),
  /// so it keeps driving a full rebuild when it flips.
  bool _connected = true;
  String? _pollError;

  // ── media browser state ──────────────────────────────────
  List<String> _subdirs = [];
  List<MediaItem> _videos = [];
  List<MediaItem> _images = [];
  bool _showImages = false;
  String _currentDir = '/';

  /// The directory whose data is actually in [_subdirs]/[_videos]/[_images].
  ///
  /// [_currentDir] changes the moment a navigation starts (toolbar reacts),
  /// but the browse storage key must NOT follow it until the listing for the
  /// new directory has arrived. If the key changed while the old data was
  /// still on screen, the keyed scrollable would remount and PageStorage
  /// would restore the NEW directory's offset against the OLD directory's
  /// content — the "flash the previous folder, then jump to the top" bug.
  String _loadedDir = '/';
  bool _loadingDir = false;
  bool _dirError = false;
  bool _gridMode = false;

  // ── auto-next (cast) ─────────────────────────────────────────
  static const _autoNextDelay = Duration(seconds: 5);

  /// A video play command sent to the TV that status has not confirmed
  /// playing yet. The receiver opens streams asynchronously; a failed open
  /// surfaces as `path == null` in the status poll.
  String? _awaitStartPath;
  DateTime? _awaitStartSince;

  /// Give up watching a play command after this long without confirmation
  /// OR failure — the link ate it, and chaining another command would race.
  static const _awaitStartTimeout = Duration(seconds: 15);

  /// True after the user interacted (picked a video / cancelled the strip /
  /// touched the transport): no auto-play until the next video actually
  /// starts. Cleared on a confirmed start or a manual play.
  bool _autoNextCancelled = false;

  /// True when the current/last play command came from the auto-next strip
  /// (vs a manual pick) — if THAT file fails to open, the follow-up strip
  /// offers a manual pick instead of auto-firing again (a folder of
  /// unplayable files would otherwise be hammered file by file).
  bool _lastPlayWasAuto = false;

  /// Guards [_showUpNext] against overlapping runs (a slow directory listing
  /// must not let the next poll show a second strip).
  bool _upNextInFlight = false;

  /// Directory video listings fetched for auto-next (the playing directory
  /// is often not the one currently on screen). Cached per directory.
  final Map<String, List<MediaItem>> _dirVideosCache = {};

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _loadDir('/');
    _poll = Timer.periodic(const Duration(seconds: 1), (_) => _tick());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _poll?.cancel();
    _ui.dispose();
    // Keep the pairing alive: closing the screen must NOT end the session,
    // so the user can re-enter the remote screen without re-scanning. Only
    // the HTTP transport is dropped; the session token survives.
    widget.remote.suspend();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // Back from background: OS-throttled timers left the link stale — poll
    // immediately instead of waiting for the next 1s tick, so the status
    // (and the auto-next monitor) catch up right away.
    if (state == AppLifecycleState.resumed) _tick();
  }

  Future<void> _tick() async {
    if (_pollInFlight || !mounted) return;
    _pollInFlight = true;
    final remote = widget.remote;
    try {
      final status = await remote.status().timeout(const Duration(seconds: 3));
      if (!mounted) return;
      _ui.mutate(() {
        _ui.status = status;
        _ui.localPlaying = null;
      });
      if (!_connected) {
        setState(() {
          _connected = true;
          _pollError = null;
        });
      }
      _evaluateAutoNext(status);
    } catch (e) {
      if (!mounted) return;
      _resetAutoNext();
      final unauthorized = e is CastException && e.message.contains('401');
      final wasConnected = _connected;
      _ui.mutate(() => _ui.localPlaying = null);
      setState(() {
        _connected = false;
        _pollError = unauthorized
            ? 'The TV ended the pairing - rescan'
            : (e is TimeoutException || e is SocketException)
            ? 'Connection lost - rescan'
            : '$e';
      });
      if (wasConnected && unauthorized) {
        // The TV ended the session (e.g. owner pressed "Unpair"). Forget the
        // saved pairing so the next entry from home opens the scanner
        // directly instead of resuming a dead session.
        unawaited(CastSessionStore().clear());
      }
    } finally {
      _pollInFlight = false;
    }
  }

  // ── auto-next ──────────────────────────────────────────────────

  /// Hide the up-next strip (no opt-out side effect).
  void _hideUpNext() {
    if (_ui.upNext == null && _ui.autoNextInSec == null) return;
    _ui.mutate(() {
      _ui.upNext = null;
      _ui.autoNextInSec = null;
      _ui.upNextOriginPath = null;
      _ui.upNextFromFailedOpen = false;
      _ui.upNextAutoFire = true;
    });
  }

  /// Stop auto-next monitoring without opting out (link down, setting off):
  /// it re-arms by itself once the TV is watched again.
  void _resetAutoNext() {
    _awaitStartPath = null;
    _awaitStartSince = null;
    _hideUpNext();
  }

  /// The user operated (transport touched / strip cancelled) — opt out of
  /// auto-play until the next video actually starts or is played manually.
  void _cancelAutoNext() {
    _resetAutoNext();
    _autoNextCancelled = true;
  }

  /// Transport touched (play/pause, volume, seek). Only an IDLE TV (strip
  /// possibly counting) opts out of auto-play: a touch during normal
  /// playback must not poison the NEXT end-of-video cycle — pausing to grab
  /// a coffee mid-video and resuming is routine, and the user still expects
  /// the binge to continue after the video ends.
  void _userTransportTouched() {
    final st = _ui.status;
    final idle =
        !st.playing &&
        (st.path == null || (st.durMs > 0 && st.posMs >= st.durMs - 1500));
    if (idle) {
      _cancelAutoNext();
    } else {
      _hideUpNext(); // backstop: no strip may linger while playing
    }
  }

  /// Runs on every successful status poll. When the TV is unresponsive — a
  /// finished video parked at its end, or a play command that never took
  /// effect — lays out the up-next strip Bilibili-style: untouched for the
  /// 5s window, the first candidate plays by itself; interacting cancels.
  void _evaluateAutoNext(CastStatus status) {
    if (!ref.read(uiSettingsProvider).castAutoNext) {
      _resetAutoNext();
      return;
    }

    // A play command is in flight: confirmed once the TV reports the new
    // path playing. A null path this late after the command means the open
    // failed on the TV (unsupported format) or the command was lost.
    final awaitPath = _awaitStartPath;
    if (awaitPath != null) {
      final waited = DateTime.now().difference(
        _awaitStartSince ?? DateTime.now(),
      );
      if (status.playing && status.path == awaitPath) {
        _awaitStartPath = null;
        _awaitStartSince = null;
        _autoNextCancelled = false; // fresh cycle for the new video
        _hideUpNext();
      } else if (!status.playing &&
          status.path == null &&
          waited >= _autoNextDelay) {
        _awaitStartPath = null;
        _awaitStartSince = null;
        // Failed to start → offer the next ones. An auto-fired file failing
        // must not arm another auto-fire (see _lastPlayWasAuto).
        _showUpNext(
          awaitPath,
          fromFailedOpen: true,
          allowAutoFire: !_lastPlayWasAuto,
        );
        return;
      } else if (waited >= _awaitStartTimeout) {
        // Neither started nor failed — stop watching; chaining another
        // command into a flaky link would only race the first one.
        _awaitStartPath = null;
        _awaitStartSince = null;
      }
      return;
    }

    // Count the visible strip down wherever it came from (an ended video, or
    // a failed open — the latter keeps path null, so it can't ride the ended
    // check below).
    if (_ui.upNext != null) {
      final origin = _ui.upNextOriginPath;
      if (origin == null ||
          !_upNextPremiseHolds(
            status,
            origin,
            fromFailedOpen: _ui.upNextFromFailedOpen,
          )) {
        _hideUpNext();
        return;
      }
      final secs = _ui.autoNextInSec ?? 0;
      if (secs <= 1) {
        final canFire = _ui.upNextAutoFire;
        final first = _ui.upNext!.first;
        _hideUpNext();
        if (canFire) _autoPlayItem(first);
      } else {
        _ui.mutate(() => _ui.autoNextInSec = secs - 1);
      }
      return;
    }

    // Finished video parked at the end with nothing happening. (Images never
    // report duration, so an image cast can't look "ended".)
    final ended =
        !status.playing &&
        status.path != null &&
        status.durMs > 0 &&
        status.posMs >= status.durMs - 1500;
    if (!ended) {
      // A started playback closes any leftover strip; a parked-but-not-ended
      // TV (idle browser, failed open already handled above) just stays.
      if (status.playing) _hideUpNext();
      return;
    }
    if (!_autoNextCancelled) {
      _showUpNext(status.path!, fromFailedOpen: false, allowAutoFire: true);
    }
  }

  /// Whether the state the strip was armed under still matches [status]: a
  /// failed-open strip needs a still-idle TV (path null, not playing); an
  /// ended strip needs the same video still parked at its end. The TV has
  /// transport controls of its own — a TV-side resume/stop during the
  /// countdown must cancel the auto-play, not be stomped by it.
  bool _upNextPremiseHolds(
    CastStatus status,
    String originPath, {
    required bool fromFailedOpen,
  }) {
    return fromFailedOpen
        ? !status.playing && status.path == null
        : status.path == originPath &&
              !status.playing &&
              status.durMs > 0 &&
              status.posMs >= status.durMs - 1500;
  }

  String _dirnameOf(String path) {
    final i = path.lastIndexOf('/');
    return i <= 0 ? '/' : path.substring(0, i);
  }

  String _normDir(String d) =>
      d.length > 1 && d.endsWith('/') ? d.substring(0, d.length - 1) : d;

  /// The [count] videos after [playingPath] in its directory (natural
  /// order); empty when it is the last one / not found.
  Future<List<MediaItem>> _upcomingVideos(String playingPath, int count) async {
    final dir = _dirnameOf(playingPath);
    final List<MediaItem> videos;
    if (_normDir(dir) == _normDir(_loadedDir)) {
      videos = _videos;
    } else {
      videos = await _cachedVideosIn(dir);
    }
    final idx = videos.indexWhere((v) => v.path == playingPath);
    if (idx < 0) return const [];
    return videos.skip(idx + 1).take(count).toList();
  }

  /// Directory listing for auto-next, cached per directory.
  Future<List<MediaItem>> _cachedVideosIn(String dir) async {
    final cached = _dirVideosCache[dir];
    if (cached != null) return cached;
    final client = ref.read(serverProvider).client;
    if (client == null) return const [];
    final result = await client.listAll(dir);
    // A failed PROPFIND must not be cached as "this folder has no videos" —
    // that would cancel auto-next for the rest of the session.
    if (result.error != null) throw StateError(result.error!);
    final videos = result.files.where((f) => f.type == MediaType.video).toList()
      ..sort((a, b) => naturalCompare(a.name, b.name));
    _dirVideosCache[dir] = videos;
    if (_dirVideosCache.length > 32) {
      _dirVideosCache.remove(_dirVideosCache.keys.first);
    }
    return videos;
  }

  /// Lay out the up-next strip for the video that just went idle.
  /// [fromFailedOpen] arms the premise check for a still-idle TV instead of
  /// a parked-at-end video; [allowAutoFire] false shows the strip as a plain
  /// manual pick (no countdown fire).
  Future<void> _showUpNext(
    String playingPath, {
    required bool fromFailedOpen,
    required bool allowAutoFire,
  }) async {
    if (_upNextInFlight || !mounted) return;
    _upNextInFlight = true;
    try {
      final upcoming = await _upcomingVideos(playingPath, 5);
      if (!mounted) return;
      // Stale: the user acted or a new play started while listing.
      if (_autoNextCancelled || _awaitStartPath != null) return;
      // Stale: the TV moved on while the listing was in flight (its own
      // transport controls keep working during the listing).
      if (!_upNextPremiseHolds(
        _ui.status,
        playingPath,
        fromFailedOpen: fromFailedOpen,
      )) {
        return;
      }
      if (upcoming.isEmpty) {
        _autoNextCancelled = true; // nothing follows — stay quiet
        return;
      }
      _ui.mutate(() {
        _ui.upNext = upcoming;
        _ui.autoNextInSec = _autoNextDelay.inSeconds;
        _ui.upNextOriginPath = playingPath;
        _ui.upNextFromFailedOpen = fromFailedOpen;
        _ui.upNextAutoFire = allowAutoFire;
      });
    } catch (_) {
      if (mounted) _autoNextCancelled = true; // listing failed — stay quiet
    } finally {
      _upNextInFlight = false;
    }
  }

  /// Send a play command (strip auto-fire or strip pick) and watch it take
  /// effect, so a failed open offers the next ones again.
  Future<void> _autoPlayItem(MediaItem item) async {
    if (_playInFlight || !mounted) return;
    _lastPlayWasAuto = true;
    _ui.mutate(() => _ui.localPlaying = true);
    _awaitStartPath = item.path;
    _awaitStartSince = DateTime.now();
    try {
      await widget.remote.play(item.path);
    } catch (_) {
      if (!mounted) return;
      _ui.mutate(() => _ui.localPlaying = null);
      _awaitStartPath = null;
      _awaitStartSince = null;
    }
  }

  /// Monotonic counter for directory loads. A superseded load (user
  /// navigated again before the PROPFIND returned — e.g. back into the
  /// parent while a child listing is still in flight) must not write its
  /// stale results over the newer navigation's state.
  int _dirLoadGen = 0;

  Future<void> _loadDir(String path) async {
    final gen = ++_dirLoadGen;
    setState(() {
      _loadingDir = true;
      _dirError = false;
      _currentDir = path;
    });
    final client = ref.read(serverProvider).client;
    List<String> subdirs = [];
    List<MediaItem> videos = [];
    List<MediaItem> images = [];
    if (client != null) {
      try {
        final result = await client.listAll(path);
        if (gen != _dirLoadGen) return;
        if (result.error != null) throw StateError(result.error!);
        subdirs = result.subdirs.toList()..sort(naturalCompare);
        final files = result.files.toList();
        // Single source of truth: MediaItem.type (same classification as
        // the main library).
        videos = files.where((f) => f.type == MediaType.video).toList()
          ..sort((a, b) => naturalCompare(a.name, b.name));
        images = files.where((f) => f.type == MediaType.image).toList()
          ..sort((a, b) => naturalCompare(a.name, b.name));
      } catch (_) {
        if (gen != _dirLoadGen) return;
        if (!mounted) return;
        setState(() {
          // `_currentDir` already names the requested folder. Clear the grids
          // and mark them loaded for THAT folder too — otherwise the toolbar
          // shows the new path while the old folder's videos stay on screen,
          // and the error banner (shown only when content is empty) never
          // appears. An honest empty-with-error beats stale content.
          _subdirs = const [];
          _videos = const [];
          _images = const [];
          _loadedDir = path;
          _loadingDir = false;
          _dirError = true;
        });
        return;
      }
    }
    if (gen != _dirLoadGen) return;
    if (!mounted) return;
    setState(() {
      _subdirs = subdirs;
      _videos = videos;
      _images = images;
      // Only now does the on-screen data match the requested directory —
      // bump the storage key together with the content so PageStorage
      // restores the offset for the directory that is actually shown.
      _loadedDir = path;
      _loadingDir = false;
    });
  }

  bool _playInFlight = false;

  Future<void> _play(MediaItem item) async {
    if (_playInFlight) return;
    _playInFlight = true;
    _autoNextCancelled = false; // manual pick starts a fresh cycle
    _lastPlayWasAuto = false;
    _hideUpNext();
    try {
      _ui.mutate(() => _ui.localPlaying = true);
      await widget.remote.play(
        item.path,
        type: item.type == MediaType.image ? 'image' : 'video',
      );
      // Videos: watch for the TV confirming the new path is actually playing
      // (opens are async on the TV; a failed open surfaces as path=null).
      // Images report no playing state — nothing to watch.
      if (item.type == MediaType.video) {
        _awaitStartPath = item.path;
        _awaitStartSince = DateTime.now();
      } else {
        _awaitStartPath = null;
        _awaitStartSince = null;
      }
    } catch (e) {
      if (!mounted) return;
      _awaitStartPath = null;
      _awaitStartSince = null;
      _ui.mutate(() => _ui.localPlaying = null);
      SmartDialog.showNotify(
        msg: 'Play failed: $e',
        notifyType: NotifyType.error,
      );
    } finally {
      _playInFlight = false;
    }
  }

  void _goUp() {
    if (_currentDir == '/') return;
    final parts = _currentDir.split('/').where((p) => p.isNotEmpty).toList();
    parts.removeLast();
    _loadDir('/${parts.join('/')}');
  }

  /// Back affordance (AppBar leading + Android system back): inside a
  /// subdirectory this goes up one level instead of leaving the remote, which
  /// matches the toolbar's up button. Only at the root it pops the screen.
  void _handleBack() {
    if (_currentDir == '/') {
      Navigator.of(context).maybePop();
    } else {
      _goUp();
    }
  }

  String _nameOf(String path) {
    final parts = path.split('/').where((p) => p.isNotEmpty).toList();
    return parts.isEmpty ? path : parts.last;
  }

  void _togglePlay() {
    _userTransportTouched();
    if (_ui.showPlaying) {
      _ui.mutate(() => _ui.localPlaying = false);
      widget.remote.pause().catchError((_) {});
    } else {
      _ui.mutate(() => _ui.localPlaying = true);
      widget.remote.resume().catchError((_) {});
    }
  }

  Future<void> _stop() async {
    _cancelAutoNext();
    try {
      await widget.remote.stop();
      if (!mounted) return;
      _ui.mutate(() => _ui.localPlaying = false);
    } catch (e) {
      if (!mounted) return;
      SmartDialog.showNotify(
        msg: 'Stop failed: $e',
        notifyType: NotifyType.error,
      );
    }
  }

  Future<void> _stepVolume(int delta) async {
    _userTransportTouched();
    try {
      final v = (_ui.status.volume + delta).clamp(0, 100);
      await widget.remote.setVolume(v);
      if (!mounted) return;
      final s = _ui.status;
      _ui.mutate(() {
        _ui.status = CastStatus(
          paired: s.paired,
          playing: s.playing,
          posMs: s.posMs,
          durMs: s.durMs,
          path: s.path,
          serverOk: s.serverOk,
          rate: s.rate,
          volume: v,
        );
      });
    } catch (_) {}
  }

  /// "Stop casting" flow: confirm, stop playback on the TV and end the
  /// session so the receiver goes back to a fresh QR.
  Future<void> _stopCasting() async {
    final stop = await SmartDialog.show<bool>(
      builder: (_) => AlertDialog(
        title: const Text('Exit cast?'),
        content: const Text(
          'Stops playback, unpairs, and the TV returns to its QR page.',
        ),
        actions: [
          TextButton(
            onPressed: () => SmartDialog.dismiss(status: SmartStatus.dialog, result: false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => SmartDialog.dismiss(status: SmartStatus.dialog, result: true),
            child: const Text('Exit cast'),
          ),
        ],
      ),
    );
    if (stop != true || !mounted) return;
    var unpaired = true;
    try {
      await widget.remote.unpair();
    } catch (_) {
      unpaired = false;
    }
    if (!mounted) return;
    if (unpaired) {
      // Forget the persisted pairing so the next cast entry shows the
      // scanner. Stop the phone-side HTTPS relay; the TV no longer needs it.
      await CastSessionStore().clear();
      await ref.read(castHttpsRelayProvider).stop();
    } else {
      // The TV never got the unpair (unreachable): its session is still
      // alive and it still shows "Paired" with no QR. Keep the saved pairing
      // + relay so the user can resume later; wiping them would strand the
      // TV with no way to re-pair.
      SmartDialog.showNotify(
        msg: 'TV unreachable - not unpaired, connection kept',
        notifyType: NotifyType.warning,
      );
    }
    if (!mounted) return;
    if (unpaired) {
      // Go straight to the scanner (camera) so the user can pair again
      // immediately, replacing this screen in the stack.
      Navigator.of(context).pushReplacement(
        MaterialPageRoute<void>(builder: (_) => const CastScanScreen()),
      );
    } else {
      Navigator.of(context).pop();
    }
  }

  /// Plain disconnect: keep the TV playing, just leave this screen. The
  /// pairing is kept so re-entering resumes without scanning.
  void _disconnectOnly() {
    widget.remote.suspend();
    Navigator.of(context).pop();
  }

  @override
  Widget build(BuildContext context) {
    return PopScope(
      // System back: inside a directory it must go up one level, not exit
      // the remote screen. At the root it pops normally.
      canPop: _currentDir == '/',
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _goUp();
      },
      child: Scaffold(
        appBar: AppBar(
          leading: BackButton(onPressed: _handleBack),
          title: const Text('Remote'),
          actions: [
            SmartPopupMenu<String>(
              tooltip: 'More',
              onSelected: (v) {
                if (v == 'disconnect') _disconnectOnly();
                if (v == 'stop') _stopCasting();
              },
              items: const [
                SmartPopupMenuItem(
                  value: 'disconnect',
                  child: ListTile(
                    dense: true,
                    leading: Icon(Icons.link_off),
                    title: Text('Disconnect remote'),
                    subtitle: Text('TV keeps playing'),
                  ),
                ),
                SmartPopupMenuItem(
                  value: 'stop',
                  child: ListTile(
                    dense: true,
                    leading: Icon(Icons.cast_connected),
                    title: Text('Exit cast'),
                    subtitle: Text('Stops playback and unpairs'),
                  ),
                ),
              ],
              child: const Icon(Icons.more_vert),
            ),
          ],
        ),
        body: LayoutBuilder(
          builder: (context, constraints) {
            // Wide screens (desktop, landscape): browser on the left, a
            // floating control panel on the right. Portrait phones keep the
            // compact stacked layout.
            if (constraints.maxWidth > 760 &&
                constraints.maxWidth > constraints.maxHeight * 1.02) {
              return Row(
                children: [
                  Expanded(
                    child: Column(
                      children: [
                        _buildStatusBar(),
                        const Divider(height: 1),
                        Expanded(child: _withUpNext(_buildBrowser())),
                      ],
                    ),
                  ),
                  const VerticalDivider(width: 1),
                  SizedBox(
                    width: 360,
                    child: Column(
                      children: [
                        Expanded(child: _buildControlPanel(asBottomBar: false)),
                      ],
                    ),
                  ),
                ],
              );
            }
            return Column(
              children: [
                _buildStatusBar(),
                const Divider(height: 1),
                Expanded(child: _withUpNext(_buildBrowser())),
                const Divider(height: 1),
                _buildControls(),
              ],
            );
          },
        ),
      ),
    );
  }

  /// Browser area with the Bilibili-style up-next strip floating at its
  /// bottom while the auto-play countdown runs. Listens to [_ui] only — the
  /// per-second countdown never rebuilds the browser behind it.
  Widget _withUpNext(Widget browser) {
    return Stack(
      children: [
        // Non-positioned on purpose: the Stack sits under an Expanded inside
        // a Column, whose cross-axis (width) constraints are LOOSE — a Stack
        // sizes itself only from non-positioned children, so a positioned
        // browser next to an empty (shrink) strip collapses it to zero
        // width. SizedBox.expand keeps it at the full available size.
        SizedBox.expand(child: browser),
        Positioned.fill(
          child: ListenableBuilder(
            listenable: _ui,
            builder: (context, _) {
              final up = _ui.upNext;
              if (up == null) return const SizedBox.shrink();
              return Align(
                alignment: Alignment.bottomCenter,
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: CastAutoNextPanel(
                    candidates: up,
                    secondsLeft: _ui.autoNextInSec ?? 0,
                    totalSeconds: _autoNextDelay.inSeconds,
                    autoFire: _ui.upNextAutoFire,
                    onPick: _play,
                    onCancel: () {
                      _autoNextCancelled = true;
                      _hideUpNext();
                    },
                  ),
                ),
              );
            },
          ),
        ),
      ],
    );
  }

  Widget _buildStatusBar() {
    final connected = _connected;
    final theme = Theme.of(context);
    return ListenableBuilder(
      listenable: _ui,
      builder: (context, _) {
        final playing = _ui.showPlaying;
        return Container(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
          color: connected
              ? playing
                    ? theme.colorScheme.primary.withValues(alpha: 0.12)
                    : null
              : theme.colorScheme.error.withValues(alpha: 0.14),
          child: Row(
            children: [
              Icon(
                connected
                    ? (playing ? Icons.cast_connected : Icons.cast)
                    : Icons.cast,
                size: 20,
                color: connected
                    ? (playing ? theme.colorScheme.primary : RCrmColors.ok)
                    : theme.colorScheme.error,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  connected
                      ? playing
                            ? 'Now playing - ${_nameOf(_ui.status.path ?? '')}'
                            : 'Connected - pick a video to play'
                      : (_pollError ?? 'Connection lost - rescan'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 14),
                ),
              ),
              if (!connected)
                IconButton(
                  tooltip: 'Rescan',
                  icon: const Icon(Icons.qr_code_scanner),
                  visualDensity: VisualDensity.compact,
                  onPressed: () async {
                    // The stored session is stale (TV restarted / session lost):
                    // drop it so the scan flow starts from a clean pairing.
                    widget.remote.suspend();
                    await CastSessionStore().clear();
                    if (!context.mounted) return;
                    Navigator.of(context).pushReplacement(
                      MaterialPageRoute<void>(
                        builder: (_) => const CastScanScreen(),
                      ),
                    );
                  },
                )
              else if (connected && !_ui.dragging)
                Text(
                  '${formatMs(_ui.status.posMs)} / ${formatMs(_ui.status.durMs)}',
                  style: TextStyle(
                    fontSize: 12,
                    color: RCrmColors.textSecondary,
                  ),
                ),
            ],
          ),
        );
      },
    );
  }

  Widget _buildBrowser() {
    if (_loadingDir && _subdirs.isEmpty && _videos.isEmpty) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_dirError && _subdirs.isEmpty && _videos.isEmpty) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.folder_off, size: 48, color: RCrmColors.textFaint),
            const SizedBox(height: 12),
            Text(
              'Failed to load folder',
              style: TextStyle(color: RCrmColors.textSecondary),
            ),
            const SizedBox(height: 8),
            TextButton(
              onPressed: () => _loadDir(_currentDir),
              child: const Text('Retry'),
            ),
          ],
        ),
      );
    }
    return Column(
      children: [
        _buildBrowserToolbar(),
        Expanded(child: _gridMode ? _buildGrid() : _buildList()),
      ],
    );
  }

  Widget _buildBrowserToolbar() {
    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 4, 4, 4),
      child: Row(
        children: [
          if (_currentDir != '/')
            IconButton(
              tooltip: 'Up',
              icon: const Icon(Icons.arrow_upward, size: 20),
              visualDensity: VisualDensity.compact,
              onPressed: _goUp,
            )
          else
            // The folder mark is a warning-tinted accent, so it reads with the
            // `warn` token: its Day variant is the deepened one, which keeps
            // it legible on the cream canvas (the fixed amber was 1.27:1).
            Icon(Icons.folder, size: 20, color: RCrmColors.warn),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              _currentDir == '/' ? 'Root' : _nameOf(_currentDir),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
          ),
          // Video / image tab switch. Kept compact (icons only) to fit the
          // remote's narrow control column.
          IconButton(
            tooltip: _showImages ? 'Show videos' : 'Show images',
            icon: Icon(
              _showImages ? Icons.movie_outlined : Icons.photo_outlined,
            ),
            visualDensity: VisualDensity.compact,
            onPressed: () => setState(() => _showImages = !_showImages),
          ),
          IconButton(
            tooltip: _gridMode ? 'List view' : 'Grid view',
            icon: Icon(_gridMode ? Icons.view_list : Icons.grid_view),
            visualDensity: VisualDensity.compact,
            onPressed: () => setState(() => _gridMode = !_gridMode),
          ),
        ],
      ),
    );
  }

  /// Scroll-position memory: the browse list/grid is rebuilt on every
  /// directory or tab change, but PageStorage restores the previous offset
  /// per (directory, tab) pair — going back up to a parent, or toggling
  /// between images/videos, lands where you left off instead of the top.
  /// Shared by list and grid mode so switching layout keeps the position.
  ///
  /// Keyed by [_loadedDir] (the directory whose data is on screen), NOT
  /// [_currentDir]: while a directory listing is loading, the old content
  /// stays mounted under the old key, so the offset is preserved until the
  /// new directory's data is ready to replace it.
  Key _browseStorageKey() => PageStorageKey<String>(
    'cast-browse:$_loadedDir#${_showImages ? 'img' : 'vid'}',
  );

  Widget _buildList() {
    final files = _showImages ? _images : _videos;
    if (_subdirs.isEmpty && files.isEmpty) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              _showImages ? Icons.photo_outlined : Icons.video_library_outlined,
              size: 48,
              color: RCrmColors.textFaint,
            ),
            const SizedBox(height: 12),
            Text(
              _showImages ? 'No images here' : 'No videos here',
              style: TextStyle(color: RCrmColors.textSecondary),
            ),
          ],
        ),
      );
    }
    final dirCount = _subdirs.length;
    // Lazy rows: only the visible ones build their thumbnails. The old
    // eagerly-built ListView constructed every VideoCard/PooledImage at once
    // (all rows rendered immediately), which queued hundreds of poster
    // generations on mobile and made thumbnails appear almost never.
    return ListView.separated(
      key: _browseStorageKey(),
      itemCount: dirCount + files.length,
      separatorBuilder: (_, _) => const Divider(height: 1, indent: 72),
      itemBuilder: (context, i) {
        if (i < dirCount) return _dirRow(_subdirs[i]);
        return _mediaRow(files[i - dirCount]);
      },
    );
  }

  /// Folder row with a content thumbnail: the first media file inside the
  /// folder (fetched lazily per visible row), or the folder icon when empty.
  Widget _dirRow(String d) {
    return InkWell(
      onTap: () => _loadDir(d),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
        child: Row(
          children: [
            SizedBox(
              width: 108,
              height: 60,
              child: ClipRRect(
                borderRadius: BorderRadius.circular(6),
                child: _FolderPreview(
                  dirPath: d,
                  fallback: Container(
                    color: RCrmColors.coal,
                    child: const Icon(
                      Icons.folder,
                      size: 28,
                      color: Color(0xFFFFB74D),
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                _nameOf(d),
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 14,
                  fontWeight: FontWeight.w500,
                ),
              ),
            ),
            const SizedBox(width: 8),
            Icon(Icons.chevron_right, size: 20, color: RCrmColors.textFaint),
          ],
        ),
      ),
    );
  }

  /// List row with a poster thumbnail on the left. Videos use the same
  /// ThumbnailService pipeline as the main app; images use PooledImage
  /// (same disk-cache + resize path as the main image grid).
  Widget _mediaRow(MediaItem v) {
    final theme = Theme.of(context);
    final isImage = v.type == MediaType.image;
    return InkWell(
      onTap: () => _play(v),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
        child: Row(
          children: [
            SizedBox(
              width: 108,
              height: 60,
              child: ClipRRect(
                borderRadius: BorderRadius.circular(6),
                child: isImage
                    ? PooledImage(
                        url: v.url,
                        fit: BoxFit.cover,
                        // Same size as the main image grid (PooledImage
                        // default) so the disk/RAM cache is shared.
                        decodeWidth: 400,
                        errorWidget: Container(
                          color: RCrmColors.coal,
                          child: Icon(
                            Icons.broken_image_outlined,
                            color: RCrmColors.textFaint,
                          ),
                        ),
                      )
                    : VideoCard(
                        key: ValueKey('cast-thumb-${v.path}'),
                        item: v,
                        compact: true,
                        onTap: () => _play(v),
                      ),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  Text(
                    v.name,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    [
                      if (!isImage && v.durationSeconds != null)
                        v.formattedDuration,
                      if (v.size > 0) v.formattedSize,
                    ].join(' • '),
                    style: TextStyle(
                      fontSize: 12,
                      color: RCrmColors.textSecondary,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 8),
            Icon(
              isImage ? Icons.image_outlined : Icons.play_circle_outline,
              color: theme.colorScheme.primary,
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildGrid() {
    return LayoutBuilder(
      builder: (context, constraints) {
        final minCard = 150.0;
        final cols = (constraints.maxWidth / minCard).floor().clamp(2, 6);
        return GridView.builder(
          key: _browseStorageKey(),
          padding: const EdgeInsets.all(8),
          gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
            crossAxisCount: cols,
            childAspectRatio: 16 / 11,
            crossAxisSpacing: 8,
            mainAxisSpacing: 8,
          ),
          itemCount:
              _subdirs.length + (_showImages ? _images.length : _videos.length),
          itemBuilder: (context, i) {
            if (i < _subdirs.length) {
              final d = _subdirs[i];
              return _FolderGridCell(
                path: d,
                name: _nameOf(d),
                onTap: () => _loadDir(d),
              );
            }
            if (_showImages) {
              final img = _images[i - _subdirs.length];
              return _ImageGridCell(
                key: ValueKey('cast-grid-img-${img.path}'),
                item: img,
                onTap: () => _play(img),
              );
            }
            final v = _videos[i - _subdirs.length];
            return VideoCard(
              key: ValueKey('cast-grid-${v.path}'),
              item: v,
              onTap: () => _play(v),
            );
          },
        );
      },
    );
  }

  /// Shared transport controls. [asBottomBar] renders it as the compact
  /// bottom bar (portrait phone); otherwise it renders as a centered panel
  /// (landscape right rail).
  Widget _buildControlPanel({required bool asBottomBar}) {
    final connected = _connected;
    final compact = asBottomBar && MediaQuery.sizeOf(context).height < 520;
    final buttonSize = compact ? 40.0 : 48.0;
    final theme = Theme.of(context);

    final controls = ListenableBuilder(
      listenable: _ui,
      builder: (context, _) {
        final playing = _ui.showPlaying;
        final dur = _ui.status.durMs;
        final pos = _ui.status.posMs.clamp(0, dur > 0 ? dur : 0);
        final shownPos =
            (_ui.dragging ? (_ui.dragMs ?? pos.toDouble()) : pos.toDouble())
                .toDouble();
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Row(
              children: [
                _TransportButton(
                  icon: playing ? Icons.pause : Icons.play_arrow,
                  // Resume/pause only makes sense once a video was selected:
                  // resume on an empty player silently does nothing, which
                  // reads as "no reaction" and invites double taps.
                  tooltip: playing
                      ? 'Pause'
                      : (_ui.status.path != null
                            ? 'Resume'
                            : 'Pick a video first'),
                  size: buttonSize,
                  filled: true,
                  onPressed: connected && (playing || _ui.status.path != null)
                      ? _togglePlay
                      : null,
                ),
                const SizedBox(width: 8),
                _TransportButton(
                  icon: Icons.stop,
                  tooltip: 'Stop',
                  size: buttonSize,
                  onPressed: connected ? _stop : null,
                ),
                const Spacer(),
                _VolumeButton(
                  icon: Icons.volume_down,
                  tooltip: 'Volume down',
                  size: buttonSize,
                  onPressed: connected ? () => _stepVolume(-10) : null,
                ),
                Container(
                  constraints: const BoxConstraints(minWidth: 44),
                  child: Text(
                    '${_ui.status.volume}',
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                _VolumeButton(
                  icon: Icons.volume_up,
                  tooltip: 'Volume up',
                  size: buttonSize,
                  onPressed: connected ? () => _stepVolume(10) : null,
                ),
              ],
            ),
            SizedBox(height: compact ? 2 : 6),
            Row(
              children: [
                Text(
                  formatMs(shownPos.round()),
                  style: TextStyle(
                    fontSize: 11,
                    color: RCrmColors.textSecondary,
                  ),
                ),
                Expanded(
                  child: SliderTheme(
                    data: SliderTheme.of(context).copyWith(
                      trackHeight: 3,
                      thumbShape: const RoundSliderThumbShape(
                        enabledThumbRadius: 7,
                      ),
                      overlayShape: const RoundSliderOverlayShape(
                        overlayRadius: 14,
                      ),
                    ),
                    child: Slider(
                      value: (dur > 0 ? shownPos : 0.0).clamp(
                        0.0,
                        dur > 0 ? dur.toDouble() : 1.0,
                      ),
                      max: dur > 0 ? dur.toDouble() : 1.0,
                      onChangeStart: connected && dur > 0
                          ? (_) {
                              // Touching the slider is already an operation:
                              // opt out (when idle) before the drag can
                              // finish, so a pending auto-fire can't race
                              // the seek.
                              _userTransportTouched();
                              _ui.mutate(() {
                                _ui.dragging = true;
                                _ui.dragMs = pos.toDouble();
                              });
                            }
                          : null,
                      onChanged: connected && dur > 0
                          ? (v) => _ui.mutate(() => _ui.dragMs = v)
                          : null,
                      onChangeEnd: connected && dur > 0
                          ? (v) {
                              final target = v.round();
                              // Cancellation already happened at drag start;
                              // the idleness check there is what keeps a
                              // mid-video seek from poisoning the cycle.
                              final s = _ui.status;
                              _ui.mutate(() {
                                _ui.dragging = false;
                                _ui.dragMs = null;
                                _ui.status = CastStatus(
                                  paired: s.paired,
                                  playing: s.playing,
                                  posMs: target,
                                  durMs: s.durMs,
                                  path: s.path,
                                  serverOk: s.serverOk,
                                  rate: s.rate,
                                  volume: s.volume,
                                );
                              });
                              widget.remote.seek(target).catchError((_) {});
                            }
                          : null,
                    ),
                  ),
                ),
                Text(
                  formatMs(dur),
                  style: TextStyle(
                    fontSize: 11,
                    color: RCrmColors.textSecondary,
                  ),
                ),
              ],
            ),
          ],
        );
      },
    );

    if (asBottomBar) {
      return SafeArea(
        child: Container(
          decoration: BoxDecoration(
            color: theme.colorScheme.surface.withValues(alpha: 0.6),
            border: Border(
              top: BorderSide(
                color: theme.colorScheme.outline.withValues(alpha: 0.2),
              ),
            ),
          ),
          padding: EdgeInsets.fromLTRB(
            16,
            compact ? 6 : 10,
            16,
            compact ? 6 : 10,
          ),
          child: controls,
        ),
      );
    }
    // Landscape right rail: card with a header, centered vertically.
    return Center(
      child: Container(
        width: 320,
        margin: const EdgeInsets.all(20),
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
        decoration: BoxDecoration(
          color: theme.colorScheme.surface.withValues(alpha: 0.7),
          borderRadius: BorderRadius.circular(20),
          border: Border.all(
            color: theme.colorScheme.outline.withValues(alpha: 0.2),
          ),
        ),
        child: controls,
      ),
    );
  }

  Widget _buildControls() => _buildControlPanel(asBottomBar: true);
}

/// Grid cell for a subdirectory: content thumbnail (first media file inside
/// the folder) or a folder icon when the folder has no media.
class _FolderGridCell extends StatelessWidget {
  final String path;
  final String name;
  final VoidCallback onTap;
  const _FolderGridCell({
    required this.path,
    required this.name,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      clipBehavior: Clip.antiAlias,
      color: RCrmColors.char,
      child: InkWell(
        onTap: onTap,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Expanded(
              child: _FolderPreview(
                dirPath: path,
                fallback: ColoredBox(
                  color: RCrmColors.char,
                  child: Center(
                    child: Icon(
                      Icons.folder,
                      size: 44,
                      color: Color(0xFFFFB74D),
                    ),
                  ),
                ),
              ),
            ),
            Padding(
              padding: const EdgeInsets.all(6),
              child: Text(
                name,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 12),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Lazily resolves the first media file inside [dirPath] — an image, or else
/// the first video (whose poster is fetched through the shared
/// [ThumbnailService] pipeline) — and paints it as a small folder preview
/// with a folder badge, falling back to [fallback] while loading / when the
/// folder has no media. Results (and in-flight requests) are cached per path
/// so each folder is listed at most once per session.
class _FolderPreview extends ConsumerStatefulWidget {
  final String dirPath;
  final Widget fallback;
  const _FolderPreview({required this.dirPath, required this.fallback});

  @override
  ConsumerState<_FolderPreview> createState() => _FolderPreviewState();
}

class _FolderPreviewState extends ConsumerState<_FolderPreview> {
  /// First media child per folder. A real hit is cached for the session; a
  /// resolved-empty result is cached briefly ([_emptyTtl]) so returning to a
  /// directory reuses folder thumbnails instead of re-probing every visible
  /// row. `listAll` reports failures via `error`; `_probe` maps those to null,
  /// and the short TTL lets a folder probed during a connectivity hiccup
  /// recover automatically.
  static final Map<String, ({MediaItem? item, DateTime? emptyUntil})> _cache =
      {};
  static const Duration _emptyTtl = Duration(seconds: 20);
  static final Map<String, Future<MediaItem?>> _inflight = {};
  final ThumbnailService _ts = ThumbnailService();

  MediaItem? _item;
  Uint8List? _poster;
  int _posterGen = 0;

  @override
  void initState() {
    super.initState();
    _item = _cache[widget.dirPath]?.item;
    _load();
  }

  @override
  void didUpdateWidget(_FolderPreview oldWidget) {
    super.didUpdateWidget(oldWidget);
    // ListView/GridView recycle elements: a slot can move to a different
    // folder without initState running again. Re-resolve from scratch so
    // the thumbnail always matches the folder it labels, never the slot.
    if (oldWidget.dirPath != widget.dirPath) {
      _posterGen++;
      _poster = null;
      _item = _cache[widget.dirPath]?.item;
      _load();
    }
  }

  Future<void> _load() async {
    final dir = widget.dirPath;
    final entry = _cache[dir];
    final cached = entry?.item;
    if (cached != null) {
      if (cached.type == MediaType.video) _loadPoster(cached);
      return;
    }
    // A resolved-empty entry (no media, or a transient failure) is honored
    // for a short window — returning to a directory must not re-probe every
    // folder row — then retried so a failed probe can recover.
    final until = entry?.emptyUntil;
    if (until != null) {
      if (DateTime.now().isBefore(until)) return;
      _cache.remove(dir);
    }
    // Dedup across rows for the same folder: rejoin an in-flight probe.
    var fut = _inflight[dir];
    if (fut == null) {
      fut = _probe(dir);
      _inflight[dir] = fut;
    }
    MediaItem? item;
    try {
      item = await fut;
    } finally {
      _inflight.remove(dir);
    }
    // Guard against the element being recycled to another folder while the
    // probe was in flight — the result must not leak onto the wrong row.
    if (!mounted || widget.dirPath != dir) return;
    _cache[dir] = item != null
        ? (item: item, emptyUntil: null)
        : (item: null, emptyUntil: DateTime.now().add(_emptyTtl));
    if (_cache.length > 500) _cache.remove(_cache.keys.first);
    setState(() {
      _item = item;
      if (item != null && item.type == MediaType.video) _loadPoster(item);
    });
  }

  /// First image directly inside [dir]; falls back to the first video so
  /// video-only folders still get a thumbnail.
  Future<MediaItem?> _probe(String dir) async {
    try {
      final client = ref.read(serverProvider).client;
      if (client == null) return null;
      final result = await client.listAll(dir);
      if (result.error != null) return null;
      MediaItem? firstVideo;
      for (final f in result.files) {
        if (f.type == MediaType.image) return f;
        if (f.type == MediaType.video && firstVideo == null) firstVideo = f;
      }
      return firstVideo;
    } catch (_) {}
    return null;
  }

  Future<void> _loadPoster(MediaItem item) async {
    final gen = ++_posterGen;
    final dir = widget.dirPath;
    try {
      final bytes = await _ts.generatePoster(item.url);
      if (!mounted || widget.dirPath != dir || gen != _posterGen) return;
      _poster = bytes;
      setState(() {});
    } catch (_) {
      if (!mounted || widget.dirPath != dir || gen != _posterGen) return;
      _poster = null;
      setState(() {});
    }
  }

  @override
  Widget build(BuildContext context) {
    final item = _item;
    if (item == null) return widget.fallback;
    final thumb = item.type == MediaType.image
        ? PooledImage(
            url: item.url,
            fit: BoxFit.cover,
            decodeWidth: 400,
            errorWidget: widget.fallback,
          )
        : (_poster != null
              ? Image.memory(
                  _poster!,
                  fit: BoxFit.cover,
                  cacheWidth: 640,
                  gaplessPlayback: true,
                  errorBuilder: (_, _, _) => widget.fallback,
                )
              : widget.fallback);
    return Stack(
      fit: StackFit.expand,
      children: [
        thumb,
        Positioned(
          right: 4,
          bottom: 4,
          child: Container(
            padding: const EdgeInsets.all(2),
            decoration: BoxDecoration(
              color: Colors.black.withValues(alpha: 0.55),
              borderRadius: BorderRadius.circular(4),
            ),
            child: const Icon(Icons.folder, size: 14, color: Color(0xFFFFB74D)),
          ),
        ),
      ],
    );
  }
}

/// Grid cell for an image file (PooledImage thumbnail).
class _ImageGridCell extends StatelessWidget {
  final MediaItem item;
  final VoidCallback onTap;
  const _ImageGridCell({super.key, required this.item, required this.onTap});

  @override
  Widget build(BuildContext context) {
    return Card(
      clipBehavior: Clip.antiAlias,
      color: RCrmColors.char,
      child: InkWell(
        onTap: onTap,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Expanded(
              child: PooledImage(
                url: item.url,
                fit: BoxFit.cover,
                // Same size as the main image grid so caches are shared.
                decodeWidth: 400,
                errorWidget: Container(
                  color: RCrmColors.coal,
                  child: Icon(
                    Icons.broken_image_outlined,
                    color: RCrmColors.textFaint,
                    size: 40,
                  ),
                ),
              ),
            ),
            Padding(
              padding: const EdgeInsets.all(6),
              child: Text(
                item.name,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 12),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _TransportButton extends StatelessWidget {
  final IconData icon;
  final String tooltip;
  final double size;
  final bool filled;
  final VoidCallback? onPressed;
  const _TransportButton({
    required this.icon,
    required this.tooltip,
    required this.size,
    this.filled = false,
    this.onPressed,
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final Widget child = Icon(icon, size: size * 0.55);
    if (!filled) {
      return IconButton(
        tooltip: tooltip,
        icon: child,
        iconSize: size * 0.55,
        onPressed: onPressed,
      );
    }
    return IconButton.filled(
      tooltip: tooltip,
      iconSize: size * 0.55,
      style: IconButton.styleFrom(
        backgroundColor: theme.colorScheme.primary,
        foregroundColor: theme.colorScheme.onPrimary,
        minimumSize: Size(size, size),
      ),
      onPressed: onPressed,
      icon: child,
    );
  }
}

class _VolumeButton extends StatelessWidget {
  final IconData icon;
  final String tooltip;
  final double size;
  final VoidCallback? onPressed;
  const _VolumeButton({
    required this.icon,
    required this.tooltip,
    required this.size,
    this.onPressed,
  });

  @override
  Widget build(BuildContext context) {
    return IconButton(
      tooltip: tooltip,
      icon: Icon(icon),
      iconSize: size * 0.5,
      onPressed: onPressed,
    );
  }
}

/// Transport state that changes every second (poll-driven) or on transport
/// taps. Held in a [ChangeNotifier] so the 1s poll notifies ONLY the small
/// status bar + control panel listeners; the media browser — including every
/// thumbnail — is never rebuilt by polling.
class _CastUiState extends ChangeNotifier {
  CastStatus status = const CastStatus(
    paired: true,
    playing: false,
    posMs: 0,
    durMs: 0,
    serverOk: false,
    rate: 1.0,
  );

  /// Optimistic transport state: set immediately on tap, cleared when the
  /// next status poll confirms (or contradicts) the server.
  bool? localPlaying;

  /// Seek slider drag state: while dragging, the slider shows local value
  /// and only /v1/seek is fired once on release.
  bool dragging = false;
  double? dragMs;

  /// Up-next auto-play strip: candidate videos laid out while the countdown
  /// runs (Bilibili-style). Null = hidden; [autoNextInSec] is the countdown.
  List<MediaItem>? upNext;
  int? autoNextInSec;

  /// Why the strip is up: the path it was armed for, whether it came from a
  /// failed open (vs a finished video), and whether the countdown may fire
  /// (false = manual-pick-only offer, e.g. after an auto-play failed).
  String? upNextOriginPath;
  bool upNextFromFailedOpen = false;
  bool upNextAutoFire = true;

  bool get showPlaying => localPlaying ?? status.playing;

  /// Apply [fn] and notify listeners once (the only way to mutate state).
  void mutate(void Function() fn) {
    fn();
    notifyListeners();
  }
}
