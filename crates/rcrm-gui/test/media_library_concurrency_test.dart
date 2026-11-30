// Regression for the bug the adversarial audit found: an unbounded,
// per-recursion fan-out could open more PROPFINDs than the server accepts;
// rejected requests were parsed as empty directories and whole subtrees
// silently vanished from the library.
import 'package:flutter_test/flutter_test.dart';
import 'package:rcrm_gui/services/media_library.dart';
import 'package:rcrm_gui/services/webdav_client.dart';

class _TreeClient extends WebDavClient {
  _TreeClient({this.failDir}) : super(baseUrl: 'http://localhost:1');

  /// Directory whose PROPFIND fails; everything else succeeds.
  final String? failDir;

  int active = 0;
  int maxActive = 0;
  final Set<String> visited = <String>{};

  @override
  Future<ListAllResult> listAll(String path) async {
    active++;
    if (active > maxActive) maxActive = active;
    visited.add(path);
    try {
      // Yield so sibling requests are genuinely in flight at the same time.
      await Future<void>.delayed(Duration.zero);
      if (path == failDir) {
        return ListAllResult(const [], const [], error: 'simulated PROPFIND failure');
      }
      if (path == '/') {
        return ListAllResult(const [], [for (var i = 0; i < 6; i++) '/d$i']);
      }
      if (RegExp(r'^/d\d$').hasMatch(path)) {
        return ListAllResult(const [], [
          for (var i = 0; i < 6; i++) '$path/s$i',
        ]);
      }
      return const ListAllResult([], []);
    } finally {
      active--;
    }
  }
}

void main() {
  test('bounded parallel scan never drops a subtree', () async {
    final client = _TreeClient();
    final library = MediaLibrary(
      client,
      debugParallelDirs: true,
      debugMaxParallelLists: 3,
    );

    await library.scanAll();

    expect(client.maxActive, lessThanOrEqualTo(3));
    // Root + 6 folders + 36 leaves: every directory must have been listed.
    expect(client.visited.length, 43);
    for (var d = 0; d < 6; d++) {
      expect(client.visited.contains('/d$d'), isTrue);
      for (var s = 0; s < 6; s++) {
        expect(client.visited.contains('/d$d/s$s'), isTrue);
      }
    }
  });

  test('one failed subtree does not wipe the rest of the library', () async {
    final client = _TreeClient(failDir: '/d2');
    final library = MediaLibrary(
      client,
      debugParallelDirs: true,
      debugMaxParallelLists: 3,
    );

    // Must complete rather than throw — a single bad folder used to bubble
    // out of Future.wait and make the provider clear the whole library.
    final result = await library.scanAll();

    expect(library.failedLists, 1);
    // The failed folder and its children are skipped, but every sibling is
    // still visited. The old silent-empty behaviour and the new whole-library
    // wipe would both fail this assertion.
    for (var d = 0; d < 6; d++) {
      if (d == 2) continue;
      expect(client.visited.contains('/d$d'), isTrue);
      for (var s = 0; s < 6; s++) {
        expect(client.visited.contains('/d$d/s$s'), isTrue);
      }
    }
    expect(result.videos, isEmpty);
  });
}
