// screens/home_screen.dart
// RCrm GUI — main shell with bottom navigation (Home / Videos / Images)
//
// Hosts three tab views: Home (recommendations + doctor), Videos (grid),
// and Images (albums). Each tab manages its own scanning and state.

import 'dart:io' show Platform;

import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../models/media_item.dart';
import '../models/album.dart';
import '../config/theme.dart';
import '../providers/keyword_provider.dart';
import '../providers/library_provider.dart';
import '../providers/server_provider.dart';
import '../utils/keywords.dart';
import '../widgets/doctor_panel.dart';
import '../widgets/album_preview.dart';
import '../widgets/media_item_menu.dart';
import '../widgets/video_card.dart';
import '../widgets/finger_preview_listener.dart';
import '../widgets/double_back_exit.dart';
import '../services/preview_player.dart';
import '../services/cast_remote.dart';
import '../services/cast_session_store.dart';
import '../utils/poster_quiet_route.dart';
import 'video_player_screen.dart';
import 'search_screen.dart';
import 'video_screen.dart';
import 'image_screen.dart';
import 'cast_receiver_screen.dart';
import 'cast_remote_screen.dart';

class HomeScreen extends ConsumerStatefulWidget {
  const HomeScreen({super.key});

  @override
  ConsumerState<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends ConsumerState<HomeScreen> {
  int _currentIndex = 0;
  bool _isRefreshing = false;

  /// True while the cast entry flow runs (session load + TV reachability
  /// check). Guards the cast button against re-entry: without it, tapping
  /// repeatedly while the check is in flight stacks a new CastScanScreen /
  /// CastRemoteScreen per tap, and each stacked scanner grabs the camera
  /// again — the app hangs and the routes pile up ("route stacking").
  bool _castBusy = false;
  final _fp = FingerPreviewState();

  /// The two rows' own key namespaces. A video can be in BOTH the
  /// recommended row and the recent row, so the two must not ask for the
  /// same GlobalKey — one of them would render blank.
  late final FingerPreviewSurface _recommended = _fp.surface('homeRecommended');
  late final FingerPreviewSurface _recent = _fp.surface('homeRecent');
  bool _fromHomeChip = false;
  final _exitGuard = DoubleBackGuard();

  final List<String> _titles = const ['RCrm', 'Videos', 'Images'];

  @override
  void initState() {
    super.initState();
    // warmUp creates a Player — defer to postFrame so the widget tree
    // renders even if media_kit native libs fail to load (Android .so arch
    // mismatch, missing codecs, etc.). Without this guard the exception
    // propagates from initState and Flutter shows a blank error page.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      try {
        PreviewPlayer.instance.warmUp();
      } catch (_) {
        // MediaKit unavailable on this device — preview features degrade
        // gracefully (cards show no hover preview, but everything else works).
      }
      _scanLibrary();
    });
  }

  Future<void> _scanLibrary() async {
    final lib = ref.read(mediaLibraryProvider);
    if (lib == null) return;
    if (mounted) setState(() => _isRefreshing = true);
    try {
      await ref.read(scanStateProvider.notifier).scan(lib);
    } catch (_) {}
    if (mounted) setState(() => _isRefreshing = false);
  }

  /// Cast entry flow. [bool _castBusy] makes it non-reentrant: while the
  /// session load / TV reachability check runs (which can take seconds when
  /// the TV was killed), further taps are ignored instead of each spawning
  /// its own push → stacked scanners/routes and an unresponsive app.
  Future<void> _openCast() async {
    if (_castBusy) return;
    setState(() => _castBusy = true);
    try {
      // If a pairing is still alive on the TV, go straight to the remote
      // screen; otherwise show the scanner.
      final saved = await CastSessionStore().load();
      if (!mounted) return;
      if (saved == null) {
        Navigator.pushNamed(context, '/cast-scan');
        return;
      }
      final remote = CastRemote.resume(saved.qr, saved.session);
      // Validate before entering: a dead session (TV restarted or owner
      // unpaired) should open the scanner directly instead of flashing an
      // error on the remote screen.
      try {
        await remote.status().timeout(const Duration(seconds: 3));
      } catch (_) {
        await CastSessionStore().clear();
        remote.disconnect();
        if (!mounted) return;
        Navigator.pushNamed(context, '/cast-scan');
        return;
      }
      if (!mounted) return;
      Navigator.push(
        context,
        MaterialPageRoute<void>(
          builder: (_) => CastRemoteScreen(remote: remote),
        ),
      );
    } finally {
      if (mounted) setState(() => _castBusy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final daySeed =
        DateTime.now().millisecondsSinceEpoch ~/ Duration.millisecondsPerDay;
    final scanState = ref.watch(scanStateProvider);
    final recommended = ref.watch(recommendedProvider(daySeed));
    final channels = ref.watch(keywordChannelsProvider);
    final allRecent = ref.watch(recentVideosProvider);
    // Exclude already-shown recommended items to avoid visual overlap.
    final recentVideos = recommended.isNotEmpty
        ? allRecent.where((v) => !recommended.contains(v)).toList()
        : allRecent;
    final albums = ref.watch(albumsProvider);

    // When an album entered from a home chip is closed, return to home tab.
    ref.listen(imageAlbumOpenProvider, (prev, next) {
      if (prev == true && next == false && _fromHomeChip) {
        _fromHomeChip = false;
        if (_currentIndex == 2) {
          _exitGuard.reset();
          setState(() => _currentIndex = 0);
        }
      }
    });

    // External album selection (home chip OR a search result) must surface on
    // the Images tab. The chip also switches the tab itself, so this covers
    // the search flow: search result -> pop -> switch to Images -> ImageScreen
    // consumes the selection. Without this, tapping an album search result
    // from the Home/Videos tab appeared to do nothing.
    ref.listen(selectedAlbumProvider, (prev, next) {
      if (next != null && _currentIndex != 2) {
        setState(() => _currentIndex = 2);
      }
    });

    // Auto re-scan when server (re)starts while already mounted.
    ref.listen(serverProvider, (prev, next) {
      if (next.isRunning && !(prev?.isRunning ?? false)) _scanLibrary();
    });

    return PopScope(
      canPop: !Platform.isAndroid && _currentIndex == 0,
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) return;
        // Back is a step out of the tab's SUB-VIEW before it is a step out of
        // the tab: an open photo album or video folder closes first, and the
        // screen that opened it does the closing — this handler must not also
        // switch tabs. Which screen that is comes from the tab, not the flag
        // alone: each publishes its own (the tab that is showing is the one with
        // something to close).
        if (_currentIndex == 2 && ref.read(imageAlbumOpenProvider)) return;
        if (_currentIndex == 1 && ref.read(videoFolderOpenProvider)) return;

        if (_currentIndex != 0) {
          _exitGuard.reset();
          setState(() => _currentIndex = 0);
          return;
        }
        // Android, on the Home tab: nothing else to pop — back would exit the
        // app. Guard it: first press hints, second exits. Non-Android lets the
        // route pop normally (canPop above).
        if (Platform.isAndroid) {
          if (_exitGuard.handleBack()) return;
          DoubleBackGuard.hint(context);
        }
      },
      child: Scaffold(
        appBar: AppBar(
          title: Text(_titles[_currentIndex]),
          actions: [
            IconButton(
              icon: const Icon(Icons.search),
              onPressed: () => Navigator.push(
                context,
                MaterialPageRoute(
                  builder: (_) => SearchScreen(
                    tabFilter: _currentIndex == 0
                        ? null
                        : _currentIndex == 1
                        ? MediaType.video
                        : MediaType.image,
                  ),
                ),
              ),
              tooltip: 'Search',
            ),
            IconButton(
              icon: _isRefreshing
                  ? SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        // Loading spinner is orange per the design system.
                        color: RCrmColors.primary,
                      ),
                    )
                  : const Icon(Icons.refresh),
              onPressed: _isRefreshing ? null : _scanLibrary,
              tooltip: 'Refresh library',
            ),
            IconButton(
              icon: _castBusy
                  ? SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: RCrmColors.primary,
                      ),
                    )
                  : const Icon(Icons.cast),
              onPressed: _castBusy ? null : _openCast,
              tooltip: 'Cast to TV',
            ),
            IconButton(
              icon: const Icon(Icons.tv),
              onPressed: () => Navigator.push(
                context,
                MaterialPageRoute<void>(
                  builder: (_) => const CastReceiverScreen(showBack: true),
                ),
              ),
              tooltip: 'Cast receiver (show QR)',
            ),
            IconButton(
              icon: const Icon(Icons.settings),
              onPressed: () => Navigator.pushNamed(context, '/settings'),
            ),
          ],
        ),
        body: Builder(
          builder: (_) {
            switch (_currentIndex) {
              case 1:
                return const VideoScreen();
              case 2:
                return const ImageScreen();
              default:
                return _buildHomeTab(
                  scanState,
                  recommended,
                  recentVideos,
                  albums,
                  channels,
                );
            }
          },
        ),
        bottomNavigationBar: BottomNavigationBar(
          currentIndex: _currentIndex,
          onTap: (index) {
            _exitGuard.reset();
            setState(() => _currentIndex = index);
          },
          items: const [
            BottomNavigationBarItem(icon: Icon(Icons.home), label: 'Home'),
            BottomNavigationBarItem(
              icon: Icon(Icons.videocam),
              label: 'Videos',
            ),
            BottomNavigationBarItem(
              icon: Icon(Icons.photo_library),
              label: 'Images',
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildHomeTab(
    ScanState scanState,
    List<MediaItem> recommended,
    List<MediaItem> recentVideos,
    List<Album> albums,
    List<KeywordChannel> channels,
  ) {
    if (scanState.isLoading && !scanState.hasCompletedOnce) {
      return const Center(child: CircularProgressIndicator());
    }
    if (scanState.error != null) {
      return _buildError(scanState.error!);
    }

    return FingerPreviewState.isMobile
        ? Listener(
            onPointerDown: (e) => _fp.onPointerDown(e, setState),
            child: _scrollContent(
              recommended,
              recentVideos,
              albums,
              channels,
              scanState,
            ),
          )
        : _scrollContent(
            recommended,
            recentVideos,
            albums,
            channels,
            scanState,
          );
  }

  Widget _scrollContent(
    List<MediaItem> recommended,
    List<MediaItem> recentVideos,
    List<Album> albums,
    List<KeywordChannel> channels,
    ScanState scanState,
  ) {
    // Mobile landscape has very limited vertical space (~400 px);
    // scale down horizontal row heights so all sections fit.
    final double rowScale =
        (FingerPreviewState.isMobile &&
            MediaQuery.of(context).orientation == Orientation.landscape)
        ? 0.68
        : 1.0;
    return RefreshIndicator(
      onRefresh: _scanLibrary,
      child: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          // ── Doctor panel ──────────────────────
          const DoctorPanel(),
          const SizedBox(height: 24),

          // A partial library is not a complete one: one failed PROPFIND
          // only skips that subtree, but the user must know the rest of the
          // library is still loading-incomplete rather than truly empty.
          if (scanState.unavailableFolders > 0)
            Padding(
              padding: const EdgeInsets.only(bottom: 16),
              child: _buildPartialLibraryNotice(scanState.unavailableFolders),
            ),

          // ── Featured / Recommended section ────
          if (recommended.isNotEmpty) ...[
            _sectionHeader(context, 'Recommended', Icons.star),
            const SizedBox(height: 12),
            SizedBox(
              height: 220 * rowScale,
              child: ListView.builder(
                scrollDirection: Axis.horizontal,
                itemExtent: 332 * rowScale,
                itemCount: recommended.length,
                itemBuilder: (context, index) {
                  return Padding(
                    padding: const EdgeInsets.only(right: 12),
                    child: SizedBox(
                      width: 320 * rowScale,
                      child: VideoCard(
                        key: FingerPreviewState.isMobile
                            ? _recommended.keyFor(recommended[index].path)
                            : ValueKey(recommended[index].url),
                        item: recommended[index],
                        preview: _recommended.isActive(recommended[index].path),
                        onTap: () => _openVideo(recommended[index]),
                        // The same long-press/right-click menu the video tab
                        // gives an item, without "Show in folder": the folder
                        // view belongs to the video tab, and a row that changed
                        // tab would be a journey, not an action on this card.
                        onMenuRequested: (at) => showMediaItemMenu(
                          context: context,
                          item: recommended[index],
                          at: at,
                          isVideo: true,
                          onOpen: () => _openVideo(recommended[index]),
                          keywords: ref
                              .read(keywordIndexProvider)
                              .setFor(recommended[index].path)
                              .labels,
                        ),
                      ),
                    ),
                  );
                },
              ),
            ),
            SizedBox(height: 24 * rowScale),
          ],

          // ── Keyword channels ─────────────────
          // The tags the library repeats most. Each row is a section named by
          // its tag; View all lands on the video tab with that filter selected,
          // which is the same list the row shows.
          for (final channel in channels) ...[
            SizedBox(height: 24 * rowScale),
            _channelSection(channel, rowScale),
          ],

          // ── Recent videos quick access ───────
          if (recentVideos.isNotEmpty) ...[
            _sectionHeader(
              context,
              'Recent Videos',
              Icons.videocam,
              onViewAll: () => setState(() => _currentIndex = 1),
            ),
            const SizedBox(height: 12),
            SizedBox(
              height: 180 * rowScale,
              child: ListView.builder(
                itemExtent: 292 * rowScale,
                scrollDirection: Axis.horizontal,
                itemCount: recentVideos.take(20).length,
                itemBuilder: (context, index) {
                  final item = recentVideos[index];
                  return Padding(
                    padding: const EdgeInsets.only(right: 12),
                    child: SizedBox(
                      width: 280 * rowScale,
                      child: VideoCard(
                        key: FingerPreviewState.isMobile
                            ? _recent.keyFor(item.path)
                            : ValueKey(item.url),
                        item: item,
                        preview: _recent.isActive(item.path),
                        onTap: () => _openVideo(item),
                        onMenuRequested: (at) => showMediaItemMenu(
                          context: context,
                          item: item,
                          at: at,
                          isVideo: true,
                          onOpen: () => _openVideo(item),
                          keywords: ref
                              .read(keywordIndexProvider)
                              .setFor(item.path)
                              .labels,
                        ),
                      ),
                    ),
                  );
                },
              ),
            ),
          ],

          // ── Albums quick access ──────────────
          if (albums.isNotEmpty) ...[
            SizedBox(height: 24 * rowScale),
            _sectionHeader(
              context,
              'Photo Albums',
              Icons.photo_library,
              onViewAll: () => setState(() => _currentIndex = 2),
            ),
            const SizedBox(height: 12),
            SizedBox(
              height: 165 * rowScale,
              child: ListView.builder(
                scrollDirection: Axis.horizontal,
                itemCount: albums.length,
                itemBuilder: (context, index) {
                  final album = albums[index];
                  return Padding(
                    padding: const EdgeInsets.only(right: 12),
                    child: _albumChip(context, album),
                  );
                },
              ),
            ),
          ],

          // ── Empty state ──────────────────────
          // Only when EVERY source is empty — a non-empty Recommended row
          // (videosMap) must never sit next to a "No media found" message.
          if (recommended.isEmpty &&
              recentVideos.isEmpty &&
              albums.isEmpty &&
              (!scanState.isLoading || scanState.hasCompletedOnce))
            _buildEmptyState(context),

          const SizedBox(height: 32),
        ],
      ),
    );
  }

  /// One keyword channel: a tag-named section whose View all applies that tag
  /// to the video tab. The row and the filtered tab show the same videos, so
  /// the button is a destination, not a different selection.
  Widget _channelSection(KeywordChannel channel, double rowScale) {
    final surface = _fp.surface('homeChannel:${channel.tag.key}');
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        _sectionHeader(
          context,
          channel.tag.label,
          Icons.tag,
          onViewAll: () => _openChannel(channel.tag),
        ),
        const SizedBox(height: 12),
        SizedBox(
          height: 180 * rowScale,
          child: ListView.builder(
            scrollDirection: Axis.horizontal,
            itemExtent: 292 * rowScale,
            itemCount: channel.items.length,
            itemBuilder: (context, index) {
              final item = channel.items[index];
              return Padding(
                padding: const EdgeInsets.only(right: 12),
                child: SizedBox(
                  width: 280 * rowScale,
                  child: VideoCard(
                    key: FingerPreviewState.isMobile
                        ? surface.keyFor(item.path)
                        : ValueKey('channel:${channel.tag.key}:${item.url}'),
                    item: item,
                    preview: surface.isActive(item.path),
                    onTap: () => _openVideo(item),
                    onMenuRequested: (at) => showMediaItemMenu(
                      context: context,
                      item: item,
                      at: at,
                      isVideo: true,
                      onOpen: () => _openVideo(item),
                      keywords: ref
                          .read(keywordIndexProvider)
                          .setFor(item.path)
                          .labels,
                    ),
                  ),
                ),
              );
            },
          ),
        ),
      ],
    );
  }

  /// A channel's View all: open that tag's result page. It is the same page the
  /// player's tag chips open and the same screen a search lands on, so a tag
  /// means one thing everywhere in the app.
  void _openChannel(KeywordTag tag) {
    Navigator.pushNamed(context, '/tag-search', arguments: tag);
  }

  Widget _sectionHeader(
    BuildContext context,
    String title,
    IconData icon, {
    VoidCallback? onViewAll,
  }) {
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 4),
      child: Row(
        children: [
          // Section marker in the orange theme color.
          Icon(icon, size: 22, color: RCrmColors.primary),
          const SizedBox(width: 10),
          // A tag can be a long word; the section title gives way rather than
          // pushing View all off the row.
          Expanded(
            child: Text(
              title,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: Theme.of(context).textTheme.headlineSmall
                  ?.copyWith(fontWeight: FontWeight.w600),
            ),
          ),
          if (onViewAll != null)
            TextButton(onPressed: onViewAll, child: const Text('View all')),
        ],
      ),
    );
  }

  Widget _albumChip(BuildContext context, album) {
    return GestureDetector(
      onTap: () {
        _fromHomeChip = true;
        ref.read(selectedAlbumProvider.notifier).select(album);
        setState(() => _currentIndex = 2);
      },
      child: Container(
        width: 140,
        decoration: BoxDecoration(
          color: Theme.of(context).colorScheme.surface,
          borderRadius: BorderRadius.circular(12),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              // RepaintBoundary isolates the clipped album preview so
              // the parent column does not repaint on every scroll frame.
              child: RepaintBoundary(
                child: ClipRRect(
                  borderRadius: const BorderRadius.vertical(
                    top: Radius.circular(12),
                  ),
                  child: AlbumPreview(urls: album.coverPreviewUrls),
                ),
              ),
            ),
            Padding(
              padding: const EdgeInsets.all(8),
              child: Text(
                album.name,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.bodyMedium,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildError(String error) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.error_outline, size: 48, color: Colors.red),
          const SizedBox(height: 16),
          Text(error, textAlign: TextAlign.center),
        ],
      ),
    );
  }

  Widget _buildPartialLibraryNotice(int count) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      decoration: BoxDecoration(
        color: Theme.of(context).colorScheme.errorContainer,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Row(
        children: [
          Icon(
            Icons.folder_off_outlined,
            size: 20,
            color: Theme.of(context).colorScheme.onErrorContainer,
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              '$count folder${count == 1 ? '' : 's'} unavailable — the rest of the library is shown',
              style: TextStyle(
                color: Theme.of(context).colorScheme.onErrorContainer,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildEmptyState(BuildContext context) {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              Icons.folder_open,
              size: 64,
              color: Theme.of(context).colorScheme.primary
                  .withValues(alpha: 0.5),
            ),
            const SizedBox(height: 16),
            Text(
              'No media found',
              style: Theme.of(context).textTheme.titleLarge,
            ),
            const SizedBox(height: 8),
            Text(
              'Add folders with media files to get started',
              style: Theme.of(context).textTheme.bodyMedium,
            ),
            const SizedBox(height: 24),
            FilledButton.icon(
              onPressed: () => Navigator.pushNamed(context, '/settings'),
              icon: const Icon(Icons.settings, size: 18),
              label: const Text('Open Settings'),
            ),
          ],
        ),
      ),
    );
  }

  void _openVideo(MediaItem item) {
    Future.microtask(() {
      if (mounted) {
        Navigator.push(
          context,
          // Creates the screen's playback player inside the push and keeps the
          // poster pool suspended for as long as it is on screen — see
          // `utils/poster_quiet_route.dart`.
          PosterQuietRoute(
            build: (warm) => VideoPlayerScreen(item: item, warmPlayer: warm),
          ),
        );
      }
    });
  }
}
