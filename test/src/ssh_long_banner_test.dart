// SPDX-License-Identifier: MIT
import 'dart:io';

import 'package:test/test.dart';
import 'package:zest_ssh_core/dartssh2.dart';
import 'package:zest_ssh_core/src/message/msg_userauth.dart';

import 'played_server.dart';

/// A server's notice before sign-in that is longer than one channel packet.
///
/// The notice comes in one packet, and OpenSSH sends a `Banner` file of up
/// to 1 MiB that way; its own client takes packets of up to 256 KiB. This
/// client took 35000 bytes at most: a notice of more than about 34 KB ended
/// the connection before sign-in, said as a packet changed or damaged on the
/// way, and such a host could not be connected to at all. Packets of up to
/// 256 KiB are taken now, and one said to be longer still ends the
/// connection as before.
///
/// The last test is against the OpenSSH server in WSL whose notice is
/// 100800 bytes (packages/zest_ssh_core/tool/test_sshd.sh starts it on
/// 127.0.0.1:2281); it skips itself where that server is not running.
void main() {
  /// A notice of [lines] numbered lines of 63 bytes each, as the real
  /// server's.
  String notice(int lines) => [
        for (var i = 1; i <= lines; i++)
          'Line ${i.toString().padLeft(4, '0')} of a long notice before sign-in, as some hosts have.\n',
      ].join();

  /// A client on a played server that sends [banner] before it lets the
  /// client in. With it: the notices it was handed, and how the sign-in
  /// ended (null where it was let in).
  Future<(List<String> notices, Object? ended)> signInWith(String banner) async {
    final server = PlayedServer();
    final notices = <String>[];
    final client = SSHClient(
      server.socket,
      username: 'deploy',
      algorithms: server.speaks,
      keepAliveInterval: null,
      onUserauthBanner: notices.add,
    );
    addTearDown(client.close);
    final ended = client.authenticated.then<Object?>((_) => null, onError: (Object e) => e);
    await server.greet();
    await server.next(SSH_Message_Userauth_Request.messageId);
    server.send([
      SSH_Message_Userauth_Banner(message: banner).encode(),
      SSH_Message_Userauth_Success().encode(),
    ]);
    return (notices, await ended.timeout(PlayedServer.patience));
  }

  test('a notice of 100 KB, three times a channel packet, is handed over whole, and the sign-in goes on', () async {
    final banner = notice(1600);
    expect(banner.length, 100800);
    final (notices, ended) = await signInWith(banner);
    expect(ended, isNull);
    expect(notices, [banner]);
  });

  test('a notice of just under 256 KiB is taken too', () async {
    // 4100 lines of 63 bytes: 258300 bytes, with the packet's own fields
    // under 262144.
    final banner = notice(4100);
    final (notices, ended) = await signInWith(banner);
    expect(ended, isNull);
    expect(notices.single.length, banner.length);
  });

  test('a packet longer than 256 KiB still ends the connection, said by its length', () async {
    final (notices, ended) = await signInWith(notice(4200));
    expect(
      ended,
      isA<SSHAuthAbortError>().having(
        (e) => '${e.reason}',
        'why',
        contains('has a length that no packet has'),
      ),
    );
    expect(notices, isEmpty);
  });

  test('a real OpenSSH server whose Banner file is 100800 bytes: signed in, its notice whole', () async {
    final env = Platform.environment;
    final host = env['ZESTSSH_TEST_SSHD_HOST'] ?? '127.0.0.1';
    final port = int.tryParse(env['ZESTSSH_TEST_LONGBANNER_SSHD_PORT'] ?? '') ?? 2281;
    final user = env['ZESTSSH_TEST_SSHD_USER'] ?? env['USERNAME'] ?? env['USER'] ?? '';
    final dir = env['ZESTSSH_TEST_SSHD_DIR'] ??
        (Platform.isWindows ? '//wsl.localhost/Ubuntu/home/$user/zestssh-sshd-test' : '${env['HOME']}/zestssh-sshd-test');
    final keyPath = '$dir/client_ed25519';
    try {
      final s = await Socket.connect(host, port, timeout: const Duration(seconds: 2));
      s.destroy();
    } catch (_) {
      markTestSkipped('the test OpenSSH server with a long notice is not running');
      return;
    }
    if (!File(keyPath).existsSync()) {
      markTestSkipped('the test key is not there');
      return;
    }
    final notices = <String>[];
    final client = SSHClient(
      await SSHSocket.connect(host, port),
      username: user,
      identities: SSHKeyPair.fromPem(File(keyPath).readAsStringSync()),
      onUserauthBanner: notices.add,
    );
    addTearDown(client.close);
    await client.authenticated.timeout(const Duration(seconds: 15));
    expect(notices, [notice(1600)]);
  });
}
