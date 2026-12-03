// SPDX-License-Identifier: MIT
import 'dart:io';

import 'package:test/test.dart';
import 'package:zest_ssh_core/dartssh2.dart';
import 'package:zest_ssh_core/src/message/msg_channel.dart';

import 'played_server.dart';

/// An `auth-agent@openssh.com` channel the server opens is taken only on a
/// connection where a session asked for agent forwarding and the server
/// said yes.
///
/// SSHClient confirmed every such channel whenever an agent handler was
/// set: on a connection whose sessions never asked for the agent (one that
/// only opened SFTP, or a forward), and on one whose server had answered no
/// to the request, which was said as "the session goes on without it". A
/// server could have the agent sign for it either way. Now the channel is
/// refused (administratively prohibited) before it is confirmed unless the
/// server set the agent up when asked, as an `x11` channel is refused where
/// no session asked for X11.
void main() {
  final identities = SSHKeyPair.fromPem(File('test/fixtures/ssh-ed25519/id_ed25519').readAsStringSync());

  /// A client signed in to a played server, forwarding an agent that holds
  /// a key (with [handler]) and counts what it is asked to sign.
  Future<(PlayedServer, int Function() signed)> signedIn({bool handler = true}) async {
    var signed = 0;
    final server = await PlayedServer.signedIn(
      client: (socket, algorithms) => SSHClient(
        socket,
        username: 'deploy',
        algorithms: algorithms,
        keepAliveInterval: null,
        agentHandler: handler ? SSHKeyPairAgent(identities, onSigned: () => signed++) : null,
      ),
    );
    addTearDown(server.client.close);
    return (server, () => signed);
  }

  /// The server opens an agent channel with its number [number].
  void openAgent(PlayedServer server, int number) => server.send([
        SSH_Message_Channel_Open(
          channelType: 'auth-agent@openssh.com',
          senderChannel: number,
          initialWindowSize: 1 << 20,
          maximumPacketSize: 32768,
        ).encode(),
      ]);

  /// The client's refusal of the channel the server numbered [number].
  Future<SSH_Message_Channel_Open_Failure> refusal(PlayedServer server, int number) async {
    final failure = SSH_Message_Channel_Open_Failure.decode(
      await server.next(SSH_Message_Channel_Open_Failure.messageId),
    );
    expect(failure.recipientChannel, number);
    expect(failure.reasonCode, SSH_Message_Channel_Open_Failure.codeAdministrativelyProhibited);
    return failure;
  }

  /// A shell with no terminal, whose request for the agent the server
  /// grants, or refuses with [granted] false.
  Future<void> shell(PlayedServer server, {required bool granted}) async {
    final shell = server.client.shell(pty: null);
    final channel = await server.confirmChannel();
    expect((await channel.nextRequest()).requestType, 'auth-agent-req@openssh.com');
    server.send([granted ? channel.success : channel.failure]);
    expect((await channel.nextRequest()).requestType, 'shell');
    server.send([channel.success]);
    await shell.timeout(PlayedServer.patience);
  }

  group('an agent channel the server opens', () {
    test('on a connection where no session asked for the agent is refused', () async {
      final (server, signed) = await signedIn();
      openAgent(server, 700);
      final failure = await refusal(server, 700);
      expect(failure.description, contains('not requested'));
      expect(await server.sent(SSH_Message_Channel_Confirmation.messageId), isFalse);
      expect(signed(), 0);
      expect(server.client.isClosed, isFalse);
    });

    test('on a connection that opened only a forward is refused', () async {
      final (server, _) = await signedIn();
      final forward = server.client.forwardLocal('10.50.0.9', 5432);
      await server.confirmChannel();
      await forward.timeout(PlayedServer.patience);
      server.takeSent();
      openAgent(server, 701);
      await refusal(server, 701);
    });

    test('after the server said no to the request is refused: the session went on without the agent', () async {
      final (server, signed) = await signedIn();
      await shell(server, granted: false);
      expect(server.client.agentForwardingRefused, isTrue);
      openAgent(server, 702);
      final failure = await refusal(server, 702);
      expect(failure.description, contains('not requested'));
      expect(signed(), 0);
    });

    test('with no agent to forward is refused', () async {
      final (server, _) = await signedIn(handler: false);
      openAgent(server, 703);
      final failure = await refusal(server, 703);
      expect(failure.description, contains('not enabled'));
    });

    test('after the server set the agent up when asked is taken, for that session and the ones after it', () async {
      final (server, _) = await signedIn();
      await shell(server, granted: true);
      openAgent(server, 704);
      final confirmed = SSH_Message_Channel_Confirmation.decode(
        await server.next(SSH_Message_Channel_Confirmation.messageId),
      );
      expect(confirmed.recipientChannel, 704);
      // OpenSSH sets the agent up once for a connection: a second channel
      // to it, for a later session's program, is taken too.
      openAgent(server, 705);
      expect(
        SSH_Message_Channel_Confirmation.decode(await server.next(SSH_Message_Channel_Confirmation.messageId))
            .recipientChannel,
        705,
      );
    });
  });
}
