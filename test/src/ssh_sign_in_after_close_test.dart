// SPDX-License-Identifier: MIT
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:zest_ssh_core/dartssh2.dart';
import 'package:zest_ssh_core/src/message/msg_service.dart';
import 'package:zest_ssh_core/src/message/msg_userauth.dart';
import 'package:zest_ssh_core/src/ssh_hostkey.dart';
import 'package:zest_ssh_core/src/ssh_userauth.dart';

import 'played_server.dart';

/// A sign-in does nothing more once its connection has ended.
///
/// A key can take long to sign: a security key waits for a touch, an agent
/// asks its person. Where the server closed the connection meanwhile, the
/// signature, when it came, was sent into a connection that is gone, and a
/// key that failed then was taken for a key that could not sign: the next
/// way of signing in was started on the ended connection (the password,
/// which then failed with an internal error, or asked its person where
/// nothing else stopped it). A message of the sign-in that comes after it
/// is over (a failure, a yes to a key, a second SERVICE_ACCEPT) starts
/// nothing either.
void main() {
  final key = SSHKeyPair.fromPem(File('test/fixtures/ssh-ed25519/id_ed25519').readAsStringSync()).single;

  /// A client with a key that signs when the test says so, on a played
  /// server that takes keys and passwords and has said yes to the key: the
  /// key is signing. With it: how the sign-in ends, how often a password
  /// was asked for, what nothing caught, and the ways of signing in tried.
  Future<(PlayedServer, _Held, Future<Object?>, int Function() asked, List<Object> uncaught, List<String> tried)>
      signing() async {
    final uncaught = <Object>[];
    var asked = 0;
    late PlayedServer server;
    late Future<Object?> ended;
    // The key is made inside the zone, so that its signing (and a failure
    // of it) is the connection's, as an agent's or a security key's is.
    late _Held held;
    late SSHClient signer;
    await runZonedGuarded(() async {
      held = _Held(key);
      server = PlayedServer();
      final client = SSHClient(
        server.socket,
        username: 'deploy',
        algorithms: server.speaks,
        keepAliveInterval: null,
        identities: [held],
        onPasswordRequest: () {
          asked++;
          return 'not asked for';
        },
      );
      addTearDown(client.close);
      signer = client;
      ended = client.authenticated.then<Object?>((_) => null, onError: (Object e) => e);
      await server.greet();
      final first = SSH_Message_Userauth_Request.decode(await server.next(SSH_Message_Userauth_Request.messageId));
      expect(first.methodName, 'none');
      server.send([SSH_Message_Userauth_Failure(methodsLeft: const ['publickey', 'password']).encode()]);
      final question = SSH_Message_Userauth_Request.decode(await server.next(SSH_Message_Userauth_Request.messageId));
      expect(question.methodName, 'publickey');
      server.takesKey(question);
      await held.asked.future.timeout(PlayedServer.patience);
    }, (error, stack) => uncaught.add(error));
    return (server, held, ended, () => asked, uncaught, signer.diagnostics.authMethodsTried);
  }

  test('a signature that comes after the server closed the connection is not sent, and nothing more is tried',
      () async {
    final (server, held, ended, asked, uncaught, tried) = await signing();
    server.hangUp();
    expect(await ended.timeout(PlayedServer.patience), isA<SSHAuthAbortError>());
    held.signNow();
    await server.settle();
    await server.settle();
    expect(asked(), 0, reason: 'a password was asked for, for a connection that is gone');
    expect(tried, isNot(contains('password')), reason: 'the password was tried on a connection that is gone');
    expect(uncaught, isEmpty);
  });

  test('a key that fails to sign after the connection closed starts no other way of signing in', () async {
    final (server, held, ended, asked, uncaught, tried) = await signing();
    server.hangUp();
    expect(await ended.timeout(PlayedServer.patience), isA<SSHAuthAbortError>());
    held.failNow(StateError('the touch was not given'));
    await server.settle();
    await server.settle();
    expect(asked(), 0, reason: 'a password was asked for, for a connection that is gone');
    expect(tried, isNot(contains('password')), reason: 'the password was tried on a connection that is gone');
    expect(uncaught, isEmpty);
  });

  test('after the sign-in, a failure or a second SERVICE_ACCEPT from the server starts no sign-in again', () async {
    var asked = 0;
    final server = await PlayedServer.signedIn(
      client: (socket, algorithms) => SSHClient(
        socket,
        username: 'deploy',
        algorithms: algorithms,
        keepAliveInterval: null,
        onPasswordRequest: () {
          asked++;
          return 'secret-of-the-test';
        },
      ),
    );
    addTearDown(server.client.close);
    server.takeSent();
    server.send([SSH_Message_Userauth_Failure(methodsLeft: const ['password']).encode()]);
    server.send([SSH_Message_Service_Accept('ssh-userauth').encode()]);
    await server.settle();
    expect(await server.sent(SSH_Message_Userauth_Request.messageId), isFalse,
        reason: 'a sign-in request went out on a connection that is signed in');
    expect(asked, lessThanOrEqualTo(1), reason: 'the password was asked for again after the sign-in');
    expect(server.client.isClosed, isFalse);
  });

  test('a password typed after the server moved on to the next sign-in method is not sent', () async {
    final passwordGate = Completer<String?>();
    final kbdAsked = Completer<void>();
    final server = PlayedServer();
    final client = SSHClient(
      server.socket,
      username: 'deploy',
      algorithms: server.speaks,
      keepAliveInterval: null,
      onPasswordRequest: () => passwordGate.future,
      onUserInfoRequest: (request) async {
        if (!kbdAsked.isCompleted) kbdAsked.complete();
        return ['one-time-code'];
      },
    );
    addTearDown(client.close);

    await server.greet();
    final first = SSH_Message_Userauth_Request.decode(await server.next(SSH_Message_Userauth_Request.messageId));
    expect(first.methodName, 'none');

    // Server invites password and keyboard-interactive; client starts password prompt and awaits it.
    server.send([
      SSH_Message_Userauth_Failure(methodsLeft: const ['password', 'keyboard-interactive']).encode(),
    ]);
    await server.settle();

    // While the user is still typing the password, the server moves on to keyboard-interactive.
    server.send([
      SSH_Message_Userauth_Failure(methodsLeft: const ['keyboard-interactive']).encode(),
    ]);
    final kbdStart = SSH_Message_Userauth_Request.decode(await server.next(SSH_Message_Userauth_Request.messageId));
    expect(kbdStart.methodName, 'keyboard-interactive');

    // Now the stale password prompt resolves: it must NOT be sent to the server.
    server.takeSent();
    passwordGate.complete('stale-password-secret');
    await server.settle();
    await server.settle();

    expect(
      await server.sent(SSH_Message_Userauth_Request.messageId),
      isFalse,
      reason: 'a late password must not be sent once auth moved to another method',
    );

    // Keyboard-interactive still finishes cleanly.
    server.send([
      SSH_Message_Userauth_InfoRequest(
        name: '',
        instruction: '',
        lang: '',
        prompts: [SSHUserInfoPrompt('Code: ', true)],
      ).encode(),
    ]);
    await kbdAsked.future.timeout(PlayedServer.patience);
    await server.next(SSH_Message_Userauth_InfoResponse.messageId);
    server.send([SSH_Message_Userauth_Success().encode()]);
    await client.authenticated.timeout(PlayedServer.patience);
  });
}

/// A key that signs when the test says so.
class _Held implements SSHKeyPair {
  _Held(this._key);

  final SSHKeyPair _key;
  final asked = Completer<void>();
  final _go = Completer<void>();

  void signNow() => _go.complete();

  void failNow(Object error) => _go.completeError(error);

  @override
  String get name => _key.name;

  @override
  String get type => _key.type;

  @override
  SSHHostKey toPublicKey() => _key.toPublicKey();

  @override
  SSHSignature sign(Uint8List data) => _key.sign(data);

  @override
  Future<SSHSignature> signAsync(Uint8List data) async {
    if (!asked.isCompleted) asked.complete();
    await _go.future;
    return _key.sign(data);
  }

  @override
  String toPem() => _key.toPem();
}
