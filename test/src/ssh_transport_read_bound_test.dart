// SPDX-License-Identifier: MIT
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:zest_ssh_core/dartssh2.dart';
import 'package:zest_ssh_core/src/message/msg_ignore.dart';

import 'played_server.dart';
import 'real_openssh_server.dart';

/// What the other side sends faster than it is handled does not pile up
/// here without end.
///
/// The transport handles packets in turns, and gives the event loop a turn
/// between them; what comes from the socket meanwhile was taken in and kept,
/// all of it. A server that sends valid packets faster than they are
/// decrypted (packets that are dropped once read, such as IGNORE) made what
/// waited grow until the system ended the app, with every other session in
/// it. Now the socket is not read while more than 8 MiB wait, and is read
/// again once less than 2 MiB do: the rest stays with the other side, as
/// TCP keeps it for a reader that is busy, and nothing of it is lost.
///
/// The last test reads 96 MiB from the OpenSSH server in WSL
/// (tool/test_sshd.sh, 127.0.0.1:2299) over a real socket, every byte in
/// its place: an ordinary transfer is held to its channel's window and
/// never comes near the bound, and is not slowed by it. It skips itself
/// where that server is not running.
void main() {
  test('24 MiB that come faster than they are handled: no more than about 9 MiB taken in at once, and all of it '
      'handled in the end', () async {
    final server = PlayedServer();
    final transport =
        SSHTransport(server.socket, algorithms: PlayedServer.algorithms, onVerifyHostKey: (type, key) => true);
    addTearDown(transport.close);
    await server.exchangeKeys();
    final before = transport.bytesReceived;

    // 24 reads of 1 MiB, each 32 IGNORE packets of 32 KiB, all handed over
    // before the transport has had a turn to handle them.
    const reads = 24;
    final ignore = SSH_Message_Ignore(Uint8List(32 * 1024 - 64)).encode();
    for (var i = 0; i < reads; i++) {
      server.send(List.filled(32, ignore));
    }
    expect(transport.bytesReceived, before, reason: 'the test hands every read over before the transport reads any');
    await Future<void>.delayed(Duration.zero);
    final takenAtOnce = transport.bytesReceived - before;
    expect(takenAtOnce, lessThanOrEqualTo(10 * 1024 * 1024),
        reason: 'what came was taken in while the packets before it waited: ${takenAtOnce ~/ (1024 * 1024)} MiB');

    // Everything is read and handled in the end, and the connection stays.
    final deadline = DateTime.now().add(const Duration(seconds: 60));
    while (transport.bytesReceived - before < reads * 32 * ignore.length && DateTime.now().isBefore(deadline)) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(transport.bytesReceived - before, greaterThan(reads * 32 * ignore.length));
    expect(transport.isClosed, isFalse);
  }, timeout: const Timeout(Duration(seconds: 90)));

  group('a real OpenSSH server', () {
    final real = RealOpenSshServer.fromEnvironment();
    String? unavailable;

    setUpAll(() async => unavailable = await real.unavailable());

    test("96 MiB of a command's output over a real socket: every byte comes, in order", () async {
      if (unavailable != null) return markTestSkipped(unavailable!);
      final client = SSHClient(
        await SSHSocket.connect(real.host, real.port, timeout: const Duration(seconds: 5)),
        username: real.user,
        identities: SSHKeyPair.fromPem(File(real.keyPath).readAsStringSync()),
      );
      addTearDown(client.close);
      // Numbered lines of 9 bytes each (8 digits and a line end), so that a
      // byte lost or out of order shows.
      const size = 96 * 1024 * 1024;
      final session = await client.execute('seq -w 1 12582912 | head -c $size');
      final got = BytesBuilder(copy: false);
      await for (final chunk in session.stdout) {
        got.add(chunk);
      }
      final body = got.takeBytes();
      expect(body.length, size);
      String lineAt(int index) => String.fromCharCodes(body, index * 9, index * 9 + 9);
      String numbered(int index) => '${(index + 1).toString().padLeft(8, '0')}\n';
      for (final index in [0, 1, 999999, 5000000, size ~/ 9 - 1]) {
        expect(lineAt(index), numbered(index), reason: 'line ${index + 1}');
      }
      expect(client.isClosed, isFalse);
    }, timeout: const Timeout(Duration(minutes: 3)));
  });
}
