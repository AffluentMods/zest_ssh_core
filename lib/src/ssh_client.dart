// SPDX-License-Identifier: MIT
import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import 'package:zest_ssh_core/src/http/http_client.dart';
import 'package:zest_ssh_core/src/sftp/sftp_client.dart';
import 'package:zest_ssh_core/src/dynamic_forward.dart';
import 'package:zest_ssh_core/src/hostkey/host_certificate.dart' show SSHHostCertificateTrust;
import 'package:zest_ssh_core/src/hostkey/hostkey_rsa.dart' show SSHRsaSignatureType;
import 'package:zest_ssh_core/src/ssh_algorithm.dart';
import 'package:zest_ssh_core/src/ssh_agent.dart';
import 'package:zest_ssh_core/src/ssh_channel.dart';
import 'package:zest_ssh_core/src/ssh_channel_id.dart';
import 'package:zest_ssh_core/src/ssh_errors.dart';
import 'package:zest_ssh_core/src/ssh_forward.dart';
import 'package:zest_ssh_core/src/ssh_keepalive.dart';
import 'package:zest_ssh_core/src/ssh_key_pair.dart';
import 'package:zest_ssh_core/src/ssh_session.dart';
import 'package:zest_ssh_core/src/ssh_transport.dart';
import 'package:zest_ssh_core/src/transport/ssh_events.dart';
import 'package:zest_ssh_core/src/transport/ssh_diagnostics.dart';
import 'package:zest_ssh_core/src/utils/async_queue.dart';
import 'package:zest_ssh_core/src/utils/list.dart';
import 'package:zest_ssh_core/src/message/msg_channel.dart';
import 'package:zest_ssh_core/src/message/msg_request.dart';
import 'package:zest_ssh_core/src/message/msg_service.dart';
import 'package:zest_ssh_core/src/message/msg_userauth.dart';
import 'package:zest_ssh_core/src/ssh_message.dart';
import 'package:zest_ssh_core/src/socket/ssh_socket.dart';
import 'package:zest_ssh_core/src/ssh_userauth.dart';
import 'package:zest_ssh_core/src/version.dart';
import 'package:meta/meta.dart';

/// https://datatracker.ietf.org/doc/html/rfc4252#section-8
typedef SSHPasswordRequestHandler = FutureOr<String?> Function();

typedef SSHChangePasswordRequestHandler = FutureOr<SSHChangePasswordResponse?>
    Function(String prompt);

/// https://datatracker.ietf.org/doc/html/rfc4256#section-3.3
typedef SSHUserInfoRequestHandler = FutureOr<List<String>?> Function(
  SSHUserInfoRequest request,
);

/// https://datatracker.ietf.org/doc/html/rfc4252#section-5.4
typedef SSHUserauthBannerHandler = void Function(String banner);

typedef SSHAuthenticatedHandler = void Function();

typedef SSHRemoteConnectionFilter = bool Function(String host, int port);

typedef SSHX11ForwardHandler = void Function(SSHX11Channel channel);

/// Decides whether an `x11` channel the server opens is taken, from where
/// the server says the X client is ([originatorIP], [originatorPort]),
/// before the channel is confirmed. Return false to refuse it.
typedef SSHX11ChannelFilter = bool Function(String originatorIP, int originatorPort);

// /// Function called when the host has sent additional host keys after the initial
// /// key exchange.
// typedef SSHHostKeysHandler = void Function(List<Uint8List>);

const _initialWindowSize = 1024 * 1024 * 2;

const _maximumPacketSize = 32768;

/// Floor applied to the maximum packet size a peer ADVERTISES for a channel.
/// A value of 0 (hostile or broken server) would otherwise make the upload
/// loop spin forever sending empty CHANNEL_DATA, and a tiny value amplifies
/// per-byte overhead; a compliant server never advertises less than this.
const _minRemoteMaximumPacketSize = 1024;

class SSHPtyConfig {
  /// Type of terminal, for example 'xterm', 'xterm-256color'.
  final String type;

  /// Width of the terminal in number of columns.
  final int width;

  /// Height of the terminal in number of rows.
  final int height;

  /// Width of the terminal in pixels. 0 if unknown.
  final int pixelWidth;

  /// Height of the terminal in pixels. 0 if unknown.
  final int pixelHeight;

  const SSHPtyConfig({
    this.type = 'xterm-256color',
    this.width = 80,
    this.height = 24,
    this.pixelWidth = 0,
    this.pixelHeight = 0,
  });
}

class SSHX11Config {
  /// Whether only a single forwarded X11 connection should be accepted.
  final bool singleConnection;

  /// X11 authentication protocol name.
  final String authenticationProtocol;

  /// X11 authentication cookie value.
  final String authenticationCookie;

  /// X11 screen number.
  final int screenNumber;

  const SSHX11Config({
    required this.authenticationCookie,
    this.singleConnection = false,
    this.authenticationProtocol = 'MIT-MAGIC-COOKIE-1',
    this.screenNumber = 0,
  });
}

class SSHRunResult {
  /// Combined output stream based on [SSHClient.runWithResult] capture flags.
  final Uint8List output;

  /// Captured stdout bytes. Empty when stdout capture is disabled.
  final Uint8List stdout;

  /// Captured stderr bytes. Empty when stderr capture is disabled.
  final Uint8List stderr;

  /// Exit code reported by the remote process if available.
  final int? exitCode;

  /// Exit signal reported by the remote process if available.
  final SSHSessionExitSignal? exitSignal;

  const SSHRunResult({
    required this.output,
    required this.stdout,
    required this.stderr,
    required this.exitCode,
    required this.exitSignal,
  });
}

class SSHClient {
  final SSHSocket socket;

  /// The username to authenticate as.
  final String username;

  /// Function invoked with debug messages.
  final SSHPrintHandler? printDebug;

  /// Function invoked with network traffic messages.
  final SSHPrintHandler? printTrace;

  /// Crypto algorithms available for the client.
  final SSHAlgorithms algorithms;

  /// Function called when the first host key is received. Return true to accept
  /// the host key, false to reject it and close the connection.
  ///
  /// **Security warning:** if this is left null (and [onVerifyHostCertificate]
  /// is not used), any host key is accepted automatically, leaving the
  /// connection open to man-in-the-middle attacks. Always supply a verifier in
  /// production code.
  final SSHHostkeyVerifyHandler? onVerifyHostKey;

  /// The certificate authorities trusted for the host, and the name it was
  /// reached by ([SSHTransport.hostCertificates]). Null, or empty lists,
  /// leave what is offered and taken exactly as it is without.
  final SSHHostCertificateTrust? hostCertificates;

  /// Called in place of [onVerifyHostKey] where the host showed a host
  /// certificate ([SSHTransport.onVerifyHostCertificate]).
  final SSHHostCertificateVerifyHandler? onVerifyHostCertificate;

  /// List of key pairs to use for authentication. Set this field to enable
  /// authentication with public key. They are tried in this order: the
  /// server is asked about each, and a key signs once the server has said
  /// that it takes it (RFC 4252, 7).
  final List<SSHKeyPair>? identities;

  /// Set this field to enable the 'password' authentication method. Return null
  /// to skip to the next available authentication method.
  final SSHPasswordRequestHandler? onPasswordRequest;

  /// Set this field to enable setting new passwords when the server requests
  /// changing password when using the 'password' authentication method. Return
  /// null to skip to the next available authentication method.
  final SSHChangePasswordRequestHandler? onChangePasswordRequest;

  /// Set this field to enable the 'keyboard-interactive' authentication method.
  /// This may be called multiple times to request additional prompts. Return
  /// null to skip to the next available authentication method.
  final SSHUserInfoRequestHandler? onUserInfoRequest;

  /// The SSH server may send banner message at any time before authentication
  /// is successful. Set this field to receive the banner message.
  final SSHUserauthBannerHandler? onUserauthBanner;

  /// A [Future] that completes normally when the client is connected to the
  // Future<void> get handshake => _handshakeCompleter.future;

  /// Function called when authentication is complete.
  final SSHAuthenticatedHandler? onAuthenticated;

  /// Function called when the server opens an incoming forwarded X11 channel.
  ///
  /// An `x11` channel is taken only where this is set and a session of this
  /// connection asked for X11 forwarding (the `x11` of [shell] or
  /// [execute], or [SSHChannel.sendX11Req]), the server did not say no,
  /// and that session is still open; then only where [x11Filter], if set,
  /// says yes. Anything else is refused (administratively prohibited)
  /// before it is confirmed: a server cannot reach the user's X display on
  /// a connection that never asked it to.
  final SSHX11ForwardHandler? onX11Forward;

  /// Decides, before it is confirmed, whether an `x11` channel that passed
  /// the checks of [onX11Forward] is taken. Null takes every such channel.
  /// One that throws refuses it.
  final SSHX11ChannelFilter? x11Filter;

  /// Optional handler for SSH agent forwarding requests.
  final SSHAgentHandler? agentHandler;

  /// Called when the server refuses agent forwarding on this connection. The
  /// session goes on without it, as it does with OpenSSH's own client; this
  /// is how whoever set [agentHandler] learns that it has no effect here.
  /// Called once for a connection: a server that has refused is not asked
  /// again.
  final void Function()? onAgentForwardingRefused;

  /// Whether the server has refused agent forwarding on this connection:
  /// asked for it, it said no, and it had not set the agent up before.
  bool get agentForwardingRefused => _agentForwardingRefused;
  bool _agentForwardingRefused = false;

  /// The server has set the agent up, for at least one session.
  bool _agentForwardingGiven = false;

  /// The server is not asked again on this connection: it refused, or it set
  /// the agent up and then said no to setting it up a second time.
  bool _agentForwardingSettled = false;

  /// The interval at which to send a keep-alive message through the [ping]
  /// method. Set this to null to disable automatic keep-alive messages.
  final Duration? keepAliveInterval;

  /// How many keep-alives in a row may go unanswered, with nothing else
  /// coming from the server either, before the connection is given up as
  /// one that has gone quiet: it ends with an [SSHNoAnswerError]. Three, as
  /// OpenSSH's ServerAliveCountMax; with [keepAliveInterval] that is four
  /// intervals at the most from the last thing heard to the end.
  final int keepAliveMaxUnanswered;

  /// Function called when additional host keys are received. This is an OpenSSH
  /// extension. May not be called if the server does not support the extension.
  // final SSHHostKeysHandler? onHostKeys;

  /// How many bytes go out, or come in, under one set of keys before the
  /// client asks for new ones: a gigabyte where nothing is said
  /// ([SSHTransport.rekeyAfterBytes]).
  final int rekeyAfterBytes;

  /// How many packets go out, or come in, under one set of keys before the
  /// client asks for new ones: 2^31 where nothing is said
  /// ([SSHTransport.rekeyAfterPackets]).
  final int rekeyAfterPackets;

  /// How long the client waits, once the server's version has come, for
  /// the server's proposal for the key exchange: 10 seconds where nothing
  /// is said ([SSHTransport.kexInitPatience]). A server that sends none in
  /// that time ends the connection with [SSHHandshakeError.kexUnanswered].
  final Duration kexInitPatience;

  /// How long an exchange of new keys after the first may take before the
  /// connection is ended: 60 seconds where nothing is said
  /// ([SSHTransport.rekeyPatience]).
  final Duration rekeyPatience;

  /// The most bytes of what is sent that wait for new keys before the
  /// connection is ended: 64 MiB where nothing is said
  /// ([SSHTransport.maxBytesAwaitingKeys]).
  final int maxBytesAwaitingKeys;

  /// Identification string advertised during the SSH version exchange (the part
  /// after `SSH-2.0-`). Defaults to [kDefaultClientIdent]
  /// (`'zest_ssh_core_<version>'`).
  final String ident;

  /// A [Future] that completes when the transport is closed, or when an error
  /// occurs. After this [Future] completes, [isClosed] will be true and no more
  /// data can be sent or received.
  Future<void> get done => _transport.done;

  /// true if the connection is closed normally or due to an error.
  bool get isClosed => _transport.isClosed;

  /// Broadcast stream of lifecycle events emitted during the connection.
  Stream<SSHEvent> get events => _eventController.stream;

  /// Diagnostics data collected across the connection lifecycle.
  SSHConnectionDiagnostics get diagnostics => _diagnostics;

  /// The kinds of signature the server has said it takes from a key that
  /// signs in ("server-sig-algs", RFC 8308, 3.1), in its order, or null
  /// where it has not said.
  List<String>? get serverSignatureAlgorithms => _transport.serverSignatureAlgorithms;

  SSHClient(
    this.socket, {
    required this.username,
    this.printDebug,
    this.printTrace,
    this.algorithms = const SSHAlgorithms(),
    this.onVerifyHostKey,
    this.hostCertificates,
    this.onVerifyHostCertificate,
    this.identities,
    this.onPasswordRequest,
    this.onChangePasswordRequest,
    this.onUserInfoRequest,
    this.onUserauthBanner,
    this.onAuthenticated,
    this.onX11Forward,
    this.x11Filter,
    this.agentHandler,
    this.onAgentForwardingRefused,
    this.keepAliveInterval = const Duration(seconds: 10),
    this.keepAliveMaxUnanswered = 3,
    this.rekeyAfterBytes = SSHTransport.defaultRekeyAfterBytes,
    this.rekeyAfterPackets = SSHTransport.defaultRekeyAfterPackets,
    this.kexInitPatience = SSHTransport.defaultKexInitPatience,
    this.rekeyPatience = SSHTransport.defaultRekeyPatience,
    this.maxBytesAwaitingKeys = SSHTransport.defaultMaxBytesAwaitingKeys,
    String ident = kDefaultClientIdent,
  }) : ident = _validateIdent(ident) {
    _diagnostics = SSHConnectionDiagnostics();
    _diagnostics.socketConnected = DateTime.now();
    _eventController.add(const SSHEventSocketConnected());

    _transport = SSHTransport(
      socket,
      isServer: false,
      printDebug: printDebug,
      printTrace: printTrace,
      algorithms: algorithms,
      onVerifyHostKey: onVerifyHostKey,
      hostCertificates: hostCertificates,
      onVerifyHostCertificate: onVerifyHostCertificate,
      onReady: _handleTransportReady,
      onPacket: _handlePacket,
      onVersionExchange: _handleVersionExchange,
      onKexNegotiated: _handleKexNegotiated,
      onKexCompleted: _handleKexCompleted,
      onHostKeyReceived: _handleHostKeyReceived,
      onExtInfo: _handleExtInfo,
      version: ident,
      rekeyAfterBytes: rekeyAfterBytes,
      rekeyAfterPackets: rekeyAfterPackets,
      kexInitPatience: kexInitPatience,
      rekeyPatience: rekeyPatience,
      maxBytesAwaitingKeys: maxBytesAwaitingKeys,
    );

    _transport.done.then(
      (_) => _handleTransportClosed(null),
      onError: (e) => _handleTransportClosed(
        e is SSHError ? e : SSHSocketError(e),
      ),
    );

    _authenticated.future.catchError(
      (error, stackTrace) => _transport.closeWithError(error, stackTrace),
    );

    if (identities != null) {
      _keyPairsLeft.addAll(identities!);
    }
  }

  static String _validateIdent(String ident) {
    if (ident.isEmpty) {
      throw ArgumentError.value(
        ident,
        'ident',
        'must not be empty',
      );
    }

    if (ident.contains('\r') || ident.contains('\n')) {
      throw ArgumentError.value(
        ident,
        'ident',
        'must not contain carriage return or newline characters',
      );
    }

    return ident;
  }

  late final SSHTransport _transport;

  final _eventController = StreamController<SSHEvent>.broadcast();

  late final SSHConnectionDiagnostics _diagnostics;

  /// A [Completer] that completes when the client has authenticated, or
  /// completes with an error if the client could not authenticate.
  final _authenticated = Completer<void>();

  /// True once WE have sent SSH_MSG_SERVICE_REQUEST(ssh-userauth), which
  /// only happens after the transport reports the host key verified. Guards
  /// against acting on an unsolicited SERVICE_ACCEPT - see
  /// [_handleServiceAccept].
  var _serviceRequestSent = false;

  /// True once we have actually offered a credential. Guards against a peer
  /// asserting SSH_MSG_USERAUTH_SUCCESS before any attempt was made - see
  /// [_handleUserauthSuccess].
  var _authenticationStarted = false;

  final _globalRequestReplyQueue = AsyncQueue<SSHMessage>();

  /// How many requests of the connection's own (a remote forward asked for
  /// or taken back, a keep-alive) went out asking for a reply and have not
  /// had it. A reply when none is owed is dropped: each was kept, the whole
  /// packet it came in with it, for as long as the connection lasted, and
  /// answered the requests made after it in place of their own replies (a
  /// security review, November 2026).
  var _globalRepliesOwed = 0;

  /// Sends [request], which asks for a reply, and waits for that reply.
  Future<SSHMessage> _askGlobal(SSH_Message_Global_Request request) async {
    _globalRepliesOwed++;
    _sendMessage(request);
    return await _globalRequestReplyQueue.next;
  }

  /// A reply to a request of the connection's own: to whoever waits for one,
  /// and dropped where no request is owed one.
  void _globalReply(SSHMessage reply) {
    if (_globalRepliesOwed == 0) {
      printDebug?.call('SSHClient: a reply to a request that was not made, dropped');
      return;
    }
    _globalRepliesOwed--;
    _globalRequestReplyQueue.add(reply);
  }

  final _channelIdAllocator = SSHChannelIdAllocator();

  final _channelOpenReplyWaiters = <int, Completer<SSHMessage>>{};

  final _channels = <int, SSHChannelController>{};

  /// The ways of signing in this client has something for and has not used
  /// up, in the order it prefers them.
  final _authMethodsLeft = Queue<SSHAuthMethod>();

  final _keyPairsLeft = Queue<SSHKeyPair>();

  /// The ways the key that is being tried may still sign in to this server,
  /// after the one it was asked about: an RSA key has a second where the
  /// server has not said what it takes ([_waysToSignInWith]).
  final _waysLeft = Queue<SSHKeyPair>();

  /// The kinds of the keys the server was not asked about, since it had
  /// said that it takes no signature they may make here, for whoever is
  /// told that the sign-in failed ([SSHAuthFailError.keysPassedOver]).
  final _keysPassedOver = <String>[];

  /// The key the server was asked about and has not said yes to: its yes is
  /// what the key signs for ([_handleUserauthPkOk]).
  SSHKeyPair? _keyAsked;

  /// The ways of signing in the server said it takes, with its last refusal
  /// ("authentications that can continue", RFC 4252, 5.1). The first thing
  /// it is asked is which they are, so nothing is tried before it has said.
  var _serverTakes = const <String>[];

  /// The ways that were tried, in the order they were first tried, for
  /// whoever is told that the sign-in failed ([SSHAuthFailError]).
  final _methodsTried = <String>[];

  final _remoteForwards = <SSHRemoteForward>{};

  late final _keepAlive = keepAliveInterval != null
      ? SSHKeepAlive(
          ping: ping,
          interval: keepAliveInterval!,
          maxUnanswered: keepAliveMaxUnanswered,
          heard: () => _transport.bytesReceived,
          onNoAnswer: _handleNoAnswer,
        )
      : null;

  /// The connection has gone quiet: keep-alives went unanswered, and nothing
  /// else came. It is given up, where it was held to be open for as long as
  /// the system held it to be.
  void _handleNoAnswer(Duration silence) {
    printDebug?.call('SSHClient: nothing from the server for $silence, giving the connection up');
    _transport.closeWithError(SSHNoAnswerError(silence, keepAliveMaxUnanswered));
  }

  SSHAuthMethod? _currentAuthMethod;

  /// Total number of authentication attempts across all methods.
  /// Capped at [_maxAuthAttempts] to prevent a malicious server from cycling
  /// the client through unlimited auth rounds.
  int _authAttemptCount = 0;
  static const int _maxAuthAttempts = 20;

  /// Number of keyboard-interactive rounds completed. Capped at
  /// [_maxKeyboardInteractiveRounds] to prevent a server from endlessly
  /// requesting info.
  int _keyboardInteractiveRounds = 0;
  static const int _maxKeyboardInteractiveRounds = 5;

  /// Maximum number of prompts allowed in a single keyboard-interactive
  /// info request. Requests exceeding this are rejected.
  static const int _maxPromptsPerRequest = 10;

  /// A [Future] that completes when the client has authenticated, or
  /// completes with an error if the client could not authenticate.
  Future<void> get authenticated => _authenticated.future;

  /// Identification string sent by the other side. For example,
  /// "SSH-2.0-OpenSSH_7.4p1". May be null if the handshake has not yet
  /// completed.
  String? get remoteVersion => _transport.remoteVersion;

  /// The server's host key as it was verified when the connection was made;
  /// null until the handshake has completed. What tells this server from
  /// another at the same address.
  Uint8List? get verifiedHostKey => _transport.verifiedHostKey;

  /// Request connections to a port on the other side be forwarded to the local
  /// side.
  /// Set [host] to null to listen on all interfaces, `"0.0.0.0"` to
  /// listen on all IPv4 interfaces, `"::"` to listen on all IPv6 interfaces,
  /// and `"localhost"` to listen on the loopback interface on all protocols.
  /// Set [port] to null to listen on a random port.
  Future<SSHRemoteForward?> forwardRemote({
    String? host,
    int? port,
    SSHRemoteConnectionFilter? filter,
  }) async {
    await _authenticated.future;

    // Lisning on all interfaces if not specified.
    host ??= '';

    // Lisning on a random port if not specified.
    port ??= 0;

    final reply = await _askGlobal(SSH_Message_Global_Request.tcpipForward(host, port));

    if (reply is SSH_Message_Request_Failure) return null;

    if (reply is! SSH_Message_Request_Success) {
      throw SSHStateError('Unexpected reply to tcpip-forward request: $reply');
    }

    final reader = SSHMessageReader(reply.requestData);
    final assignedPort = port != 0 ? port : reader.readUint32();

    final remoteForward = SSHRemoteForward(this, host, assignedPort, filter);
    _remoteForwards.add(remoteForward);

    return remoteForward;
  }

  /// Cancel a previous request to forward connections to a port on the other
  /// side. Returns [true] if successful, [false] otherwise.
  /// See also: [forwardRemote].
  Future<bool> cancelForwardRemote(SSHRemoteForward forward) async {
    await _authenticated.future;

    if (!_remoteForwards.remove(forward)) return false;

    final reply = await _askGlobal(
      SSH_Message_Global_Request.cancelTcpipForward(
        bindAddress: forward.host,
        bindPort: forward.port,
      ),
    );
    if (reply is SSH_Message_Request_Failure) {
      return false;
    }

    return true;
  }

  /// Forward connections to a [localHost]:[localPort] to [remoteHost]:[remotePort]
  /// [localHost] and [localPort] are only required by the protocol and do not
  /// need to be specified in most cases.
  Future<SSHForwardChannel> forwardLocal(
    String remoteHost,
    int remotePort, {
    String localHost = 'localhost',
    int localPort = 0,
  }) async {
    await _authenticated.future;
    final channelController = await _openForwardLocalChannel(
      localHost,
      localPort,
      remoteHost,
      remotePort,
    );
    return SSHForwardChannel(channelController.channel);
  }

  /// Start a local SOCKS5 server that forwards outbound `CONNECT` requests
  /// through this SSH connection.
  ///
  /// This is similar to `ssh -D`. Only SOCKS5 with `NO AUTH` and `CONNECT`
  /// is supported. Use [filter] to optionally deny specific target
  /// destinations. Use [options] to tune timeouts and connection limits.
  ///
  /// Not supported on platforms without `dart:io`.
  Future<SSHDynamicForward> forwardDynamic({
    String bindHost = '127.0.0.1',
    int? bindPort,
    SSHDynamicForwardOptions options = const SSHDynamicForwardOptions(),
    SSHDynamicConnectionFilter? filter,
  }) async {
    await _authenticated.future;
    return startDynamicForward(
      bindHost: bindHost,
      bindPort: bindPort,
      options: options,
      filter: filter,
      dial: forwardLocal,
    );
  }

  /// Forward local connections to a remote Unix domain socket at [remoteSocketPath] on the
  /// remote side via a `direct-streamlocal@openssh.com` channel.
  ///
  /// This is the equivalent of `ssh -L localPort:remoteSocketPath`.
  Future<SSHForwardChannel> forwardLocalUnix(
    String remoteSocketPath,
  ) async {
    await _authenticated.future;
    final channelController = await _openForwardLocalUnixChannel(
      remoteSocketPath,
    );
    return SSHForwardChannel(channelController.channel);
  }

  /// Execute [command] on the remote side. Returns a [SSHChannel] that can be
  /// used to read and write to the remote side.
  Future<SSHSession> execute(
    String command, {
    SSHPtyConfig? pty,
    SSHX11Config? x11,
    Map<String, String>? environment,
  }) async {
    await _authenticated.future;

    final channelController = await _openSessionChannel();

    if (environment != null) {
      for (var pair in environment.entries) {
        final envOk = await channelController.sendEnv(pair.key, pair.value);
        if (!envOk) {
          _refused(channelController, 'Failed to set environment variable: ${pair.key}');
        }
      }
    }

    await _askAgentForwarding(channelController);

    if (pty != null) {
      final ptyOk = await channelController.sendPtyReq(
        terminalType: pty.type,
        terminalWidth: pty.width,
        terminalHeight: pty.height,
        terminalPixelWidth: pty.pixelWidth,
        terminalPixelHeight: pty.pixelHeight,
      );
      if (!ptyOk) {
        _refused(channelController, 'Failed to start pty');
      }
    }

    if (x11 != null) {
      final x11Ok = await channelController.sendX11Req(
        singleConnection: x11.singleConnection,
        authenticationProtocol: x11.authenticationProtocol,
        authenticationCookie: x11.authenticationCookie,
        screenNumber: x11.screenNumber,
      );
      if (!x11Ok) {
        _refused(channelController, 'Failed to request x11 forwarding');
      }
    }

    // The session is there before the program is asked for. What a server
    // sends behind its yes (what the program printed, how it ended) can come
    // in the same read as the yes, for a program that ends at once: a
    // request that found no session listening was dropped, and how the
    // program had ended was never known.
    final session = SSHSession(channelController.channel);
    final success = await channelController.sendExec(command);
    if (!success) {
      _refused(channelController, 'Failed to execute');
    }

    return session;
  }

  /// Start a shell on the remote side. Returns a [SSHSession] that can be
  /// used to read, write and control the pty on the remote side.
  Future<SSHSession> shell({
    SSHPtyConfig? pty = const SSHPtyConfig(),
    SSHX11Config? x11,
    Map<String, String>? environment,
  }) async {
    await _authenticated.future;

    final channelController = await _openSessionChannel();

    if (environment != null) {
      for (var pair in environment.entries) {
        final envOk = await channelController.sendEnv(pair.key, pair.value);
        if (!envOk) {
          _refused(channelController, 'Failed to set environment variable: ${pair.key}');
        }
      }
    }

    await _askAgentForwarding(channelController);

    if (pty != null) {
      final ok = await channelController.sendPtyReq(
        terminalType: pty.type,
        terminalWidth: pty.width,
        terminalHeight: pty.height,
        terminalPixelWidth: pty.pixelWidth,
        terminalPixelHeight: pty.pixelHeight,
      );
      if (!ok) {
        _refused(channelController, 'Failed to start pty');
      }
    }

    if (x11 != null) {
      final x11Ok = await channelController.sendX11Req(
        singleConnection: x11.singleConnection,
        authenticationProtocol: x11.authenticationProtocol,
        authenticationCookie: x11.authenticationCookie,
        screenNumber: x11.screenNumber,
      );
      if (!x11Ok) {
        _refused(channelController, 'Failed to request x11 forwarding');
      }
    }

    // (There before the shell is asked for, as in [execute]: an account
    // whose shell prints a notice and leaves has ended by the time the
    // server's yes is read.)
    final session = SSHSession(channelController.channel);
    if (!await channelController.sendShell()) {
      _refused(channelController, 'Failed to start shell');
    }

    return session;
  }

  Future<void> subsystem(String subsystem) async {
    await _authenticated.future;

    final channelController = await _openSessionChannel();
    await _startSubsystem(channelController, subsystem);
  }

  /// Asks for [subsystem] on a session channel and waits for the server's
  /// answer. A server that refuses it (the subsystem is not set up there) is
  /// an error here, with the channel closed, and not a channel on which
  /// nothing ever answers.
  Future<void> _startSubsystem(SSHChannelController channelController, String subsystem) async {
    if (!await channelController.sendSubsystem(subsystem)) {
      _refused(channelController, 'The server refused the "$subsystem" subsystem');
    }
  }

  /// Asks the server to forward the agent for the session on
  /// [channelController], where there is one to forward. Its answer is no
  /// reason to give the session up, whatever it is: OpenSSH's own client
  /// does not even wait for it.
  ///
  /// A server answers no for one of two reasons. It allows no agent
  /// forwarding (its configuration, or the key that signed in is marked so):
  /// the session goes on without the agent, and [onAgentForwardingRefused]
  /// is told, once. Or it has set the agent up already: OpenSSH does that
  /// once for a connection, for every session on it, and says no to doing
  /// it a second time, so the second session of a connection gets a no
  /// while the agent is there for it. Either way the answer stands for the
  /// connection and the server is not asked again, where it was asked, and
  /// said no, for every command. A server that sets the agent up for each
  /// session by itself says yes each time, and goes on being asked.
  Future<void> _askAgentForwarding(SSHChannelController channelController) async {
    if (agentHandler == null || _agentForwardingSettled) return;
    if (await channelController.sendAgentForwardingRequest()) {
      _agentForwardingGiven = true;
      return;
    }
    // (Two sessions started at once both asked before either was answered.)
    if (_agentForwardingSettled) return;
    _agentForwardingSettled = true;
    if (_agentForwardingGiven) return;
    _agentForwardingRefused = true;
    onAgentForwardingRefused?.call();
  }

  /// The server refused what [channelController]'s channel was opened for.
  /// The channel is closed in full before the refusal is thrown: a close that
  /// waits for the other side to end first would wait as long as the
  /// connection lasts, nothing having been started there that could end, and
  /// the channel would count against the sessions the server allows one
  /// connection for all that time.
  Never _refused(SSHChannelController channelController, String message) {
    channelController.destroy();
    throw SSHChannelRequestError(message);
  }

  /// Open a new SFTP session. Returns a [SftpClient] that can be used to
  /// interact with the remote side.
  Future<SftpClient> sftp() async {
    await _authenticated.future;

    final channelController = await _openSessionChannel();
    await _startSubsystem(channelController, 'sftp');

    return SftpClient(
      channelController.channel,
      printDebug: printDebug,
      printTrace: printTrace,
    );
  }

  /// Create a new [SSHHttpClient] that can be used to make HTTP requests
  /// that are tunneled over the SSH connection. The returned [SSHHttpClient]
  /// is a very basic implementation, only intended for making simple requests.
  SSHHttpClient httpClient() {
    return SSHHttpClient(this);
  }

  /// Execute [command] on the remote side non-interactively. Returns a
  /// [Future<Uint8List>] that completes with the combined command output.
  /// This is a convenience method over [execute]. If [stdout] is false,
  /// the standard output of the command will be ignored. If [stderr] is
  /// false, the standard error of the command will be ignored.
  ///
  /// Use [runWithResult] when you need separate stdout/stderr bytes or exit
  /// metadata (`exitCode`/`exitSignal`). It reads for as long and as much as
  /// the server sends, and a timeout put on it stops only whoever waits: where
  /// the server is not to decide that, [runCapped].
  Future<Uint8List> run(
    String command, {
    bool runInPty = false,
    bool stdout = true,
    bool stderr = true,
    Map<String, String>? environment,
  }) async {
    final result = await runWithResult(
      command,
      runInPty: runInPty,
      stdout: stdout,
      stderr: stderr,
      environment: environment,
    );

    return result.output;
  }

  /// Execute [command] on the remote side non-interactively and return
  /// output together with exit metadata.
  Future<SSHRunResult> runWithResult(
    String command, {
    bool runInPty = false,
    bool stdout = true,
    bool stderr = true,
    Map<String, String>? environment,
  }) async {
    final session = await execute(
      command,
      pty: runInPty ? const SSHPtyConfig() : null,
      environment: environment,
    );

    final outputBuilder = BytesBuilder(copy: false);
    final stdoutBuilder = BytesBuilder(copy: false);
    final stderrBuilder = BytesBuilder(copy: false);
    final stdoutDone = Completer<void>();
    final stderrDone = Completer<void>();

    session.stdout.listen(
      stdout
          ? (data) {
              outputBuilder.add(data);
              stdoutBuilder.add(data);
            }
          : (_) {},
      onDone: stdoutDone.complete,
      onError: stderrDone.completeError,
    );

    session.stderr.listen(
      stderr
          ? (data) {
              outputBuilder.add(data);
              stderrBuilder.add(data);
            }
          : (_) {},
      onDone: stderrDone.complete,
      onError: stderrDone.completeError,
    );

    await stdoutDone.future;
    await stderrDone.future;
    await session.done;

    return SSHRunResult(
      output: outputBuilder.takeBytes(),
      stdout: stdoutBuilder.takeBytes(),
      stderr: stderrBuilder.takeBytes(),
      exitCode: session.exitCode,
      exitSignal: session.exitSignal,
    );
  }

  /// What [command] prints on its standard output, read for no longer than
  /// [timeout] and for no more than [maxBytes], for a question put to a host
  /// where the answer is a few lines: the answer of a hostile host can be
  /// neither long nor late.
  ///
  /// At the limit the channel is closed and what fits is the answer. At the
  /// timeout the channel is closed and this fails with a [TimeoutException].
  /// Closed means it is over from this side, whatever the host goes on doing:
  /// nothing more it sends is read, and its window is not opened again. (A
  /// timeout put on [run] only stops whoever waits: the channel stays open,
  /// its window goes on opening, and the bytes pile up for ever. 91 MB more
  /// from a host added 195 MB to the app.) Its standard error is read and
  /// dropped.
  Future<Uint8List> runCapped(
    String command, {
    required int maxBytes,
    required Duration timeout,
  }) {
    final answer = Completer<Uint8List>();
    final output = BytesBuilder(copy: false);
    SSHSession? session;
    late final Timer deadline;

    void finish([Object? error, StackTrace? stack]) {
      if (answer.isCompleted) return;
      deadline.cancel();
      session?.destroy();
      if (error != null) {
        answer.completeError(error, stack);
      } else {
        answer.complete(output.takeBytes());
      }
    }

    deadline = Timer(timeout, () {
      finish(TimeoutException('No answer to the command in time', timeout));
    });

    execute(command).then((started) {
      // (The channel opened after all, with nobody waiting any more.)
      if (answer.isCompleted) {
        started.destroy();
        return;
      }
      session = started;
      started.stderr.listen((_) {}, onError: (Object _) {});
      started.stdout.listen(
        (chunk) {
          if (answer.isCompleted) return;
          final room = maxBytes - output.length;
          output.add(chunk.length <= room ? chunk : Uint8List.sublistView(chunk, 0, room));
          if (output.length >= maxBytes) finish();
        },
        onDone: finish,
        onError: finish,
      );
    }, onError: finish);

    return answer.future;
  }

  /// Send a empty message to the server to keep the connection alive.
  Future<void> ping() async {
    await _authenticated.future;
    await _askGlobal(SSH_Message_Global_Request.keepAlive());
  }

  /// Shutdown the entire SSH connection. Sessions and channels will also be
  /// closed immediately.
  void close() {
    _closeChannels(_closedUnanswered());
    _transport.close();
    // _handleTransportClosed will emit the disconnect event and close the
    // stream controller, so we don't duplicate that here.
  }

  /// What a request fails with that was still waiting for its reply when the
  /// connection was closed, where nothing else says why it was.
  static SSHStateError _closedUnanswered() =>
      SSHStateError('Connection closed before the request was answered');

  /// Close all channels that are currently open, the connection having ended
  /// with [because].
  void _closeChannels(Object because) {
    for (final channel in _channels.values) {
      // One channel failing to tear down (e.g. a send on an already-dead
      // transport) must not abort this loop and leave the remaining channels
      // undestroyed with leaked done futures, or skip _channels.clear().
      try {
        channel.destroy(because);
      } catch (e) {
        printDebug?.call('SSHClient._closeChannels - destroy error: $e');
      }
      _channelIdAllocator.release(channel.localId);
    }

    _channels.clear();
  }

  void _handleVersionExchange(String localVersion, String remoteVersion) {
    _diagnostics.versionExchanged = DateTime.now();
    _eventController.add(SSHEventVersionExchange(
      localVersion: localVersion,
      remoteVersion: remoteVersion,
    ));
  }

  void _handleKexNegotiated({
    required String kex,
    required String cipher,
    required String mac,
    required String hostKey,
  }) {
    _diagnostics.negotiatedKex = kex;
    _diagnostics.negotiatedCipher = cipher;
    _diagnostics.negotiatedMac = mac;
    _diagnostics.negotiatedHostKey = hostKey;
    _eventController.add(SSHEventKexStarted(
      kexAlgorithm: kex,
      cipher: cipher,
      mac: mac,
      hostKeyAlgorithm: hostKey,
    ));
  }

  void _handleKexCompleted(Duration duration) {
    _diagnostics.kexCompleted = DateTime.now();
    _eventController.add(SSHEventKexCompleted(duration: duration));
  }

  void _handleHostKeyReceived(String keyType, String fingerprint) {
    _eventController.add(SSHEventHostKeyReceived(
      keyType: keyType,
      fingerprint: fingerprint,
    ));
  }

  void _handleExtInfo() {
    _diagnostics.serverExtensions = _transport.serverExtensions;
  }

  void _handleTransportReady() {
    printDebug?.call('SSHClient._onTransportReady');
    _requestAuthentication();
  }

  void _handleTransportClosed(SSHError? error) {
    printDebug?.call('SSHClient._onTransportClosed (error: $error)');
    if (!_authenticated.isCompleted) {
      printDebug?.call('SSHClient: Auth was NOT completed - transport died during handshake. Underlying: $error');
      _authenticated.completeError(
        SSHAuthAbortError('Connection closed before authentication', error),
      );
    }
    _keepAlive?.stop();

    // Complete any pending channel-open waiters so callers (e.g.
    // forwardLocalUnix) don't hang forever when the connection drops. They
    // fail with what ended the connection, as a request that was waiting
    // does (below), and with this where it closed with no error.
    for (final entry in _channelOpenReplyWaiters.entries) {
      if (!entry.value.isCompleted) {
        entry.value.completeError(
          error ?? SSHStateError('Connection closed while waiting for channel open'),
        );
      }
    }
    _channelOpenReplyWaiters.clear();

    // Nor does a request still waiting for its reply: none will come. The
    // connection's own (a remote forward asked for or taken back, a
    // keep-alive) and those of its channels (a terminal, a shell, a command,
    // a subsystem) all fail with what ended the connection.
    final because = error ?? _closedUnanswered();
    _globalRequestReplyQueue.close(because);

    try {
      _closeChannels(because);
    } catch (e) {
      printDebug?.call("SSHClient::_handleTransportClosed - error: $e");
    }

    _eventController.add(const SSHEventDisconnect(
      reasonCode: 0,
      description: 'Transport closed',
    ));
    _eventController.close();
  }

  void _handlePacket(Uint8List payload) {
    try {
      _dispatchMessage(payload);
    } catch (e) {
      rethrow;
    }
  }

  /// Handles a raw SSH packet. This method is only exposed for testing purposes.
  @visibleForTesting
  void handlePacket(Uint8List packet) => _handlePacket(packet);

  void _sendMessage(SSHMessage message) {
    printTrace?.call('-> $socket: $message');
    _transport.sendPacket(message.encode());
  }

  void _catch(FutureOr<dynamic> Function() fn) {
    Future.sync(fn).catchError((e, st) {
      _transport.closeWithError(SSHInternalError(e), st);
    });
  }

  void _dispatchMessage(Uint8List message) {
    final messageId = SSHMessage.readMessageId(message);
    switch (messageId) {
      case SSH_Message_Service_Accept.messageId:
        return _handleServiceAccept(message);
      case SSH_Message_Userauth_Success.messageId:
        return _handleUserauthSuccess();
      case SSH_Message_Userauth_Failure.messageId:
        return _handleUserauthFailure(message);
      case SSH_Message_Userauth_Passwd_ChangeReq.messageId:
        return _handleUserauthIntermidiate(message);
      case SSH_Message_Userauth_Banner.messageId:
        return _handleUserauthBanner(message);
      case SSH_Message_Global_Request.messageId:
        return _handleGlobalRequest(message);
      case SSH_Message_Request_Success.messageId:
        return _handleGlobalRequestSuccess(message);
      case SSH_Message_Request_Failure.messageId:
        return _handleGlobalRequestFailure(message);
      case SSH_Message_Channel_Open.messageId:
        return _handleChannelOpen(message);
      case SSH_Message_Channel_Confirmation.messageId:
        return _handleChannelConfirmation(message);
      case SSH_Message_Channel_Open_Failure.messageId:
        return _handleChannelOpenFailure(message);
      case SSH_Message_Channel_Window_Adjust.messageId:
        return _handleChannelWindowAdjust(message);
      case SSH_Message_Channel_Success.messageId:
        return _handleChannelSuccess(message);
      case SSH_Message_Channel_Failure.messageId:
        return _handleChannelFailure(message);
      case SSH_Message_Channel_Data.messageId:
        return _handleChannelData(message);
      case SSH_Message_Channel_Extended_Data.messageId:
        return _handleChannelExtendedData(message);
      case SSH_Message_Channel_EOF.messageId:
        return _handleChannelEOF(message);
      case SSH_Message_Channel_Close.messageId:
        return _handleChannelClose(message);
      case SSH_Message_Channel_Request.messageId:
        return _handleChannelRequest(message);
      default:
        printDebug?.call('unknown messageId: $messageId');
    }
  }

  void _handleServiceAccept(Uint8List payload) {
    final message = SSH_Message_Service_Accept.decode(payload);
    printTrace?.call('<- $socket: $message');

    // A second one, after the sign-in is over, starts nothing.
    if (_signInOver) {
      printDebug?.call('SSHClient: ignoring SERVICE_ACCEPT after the sign-in');
      return;
    }

    // Defence in depth behind the transport's pre-handshake gate: only act
    // on a SERVICE_ACCEPT we actually asked for. An unsolicited one is how a
    // man-in-the-middle tricks the client into starting authentication -
    // and therefore sending the user's password - before the host key has
    // been accepted. Ignoring it here means even a transport regression
    // cannot turn a stray packet into a credential disclosure.
    if (!_serviceRequestSent) {
      printDebug?.call(
          'SSHClient: ignoring unsolicited SERVICE_ACCEPT (no request sent)');
      return;
    }

    switch (message.serviceName) {
      case 'ssh-userauth':
        return _startAuthentication();
      default:
        printDebug?.call('unknown serviceName: ${message.serviceName}');
    }
  }

  void _handleUserauthSuccess() {
    printTrace?.call('<- $socket: SSH_Message_Userauth_Success');
    printDebug?.call('SSHClient._handleUserauthSuccess');

    // Only a SUCCESS for an attempt we actually made counts. Without this a
    // server (or MITM) could assert "you're authenticated" before any
    // credential was offered, and the client would proceed to open channels
    // and run the user's startup commands against an unauthenticated peer.
    if (!_authenticationStarted) {
      printDebug?.call(
          'SSHClient: ignoring USERAUTH_SUCCESS before authentication began');
      return;
    }
    if (_authenticated.isCompleted) return;
    _diagnostics.authenticated = DateTime.now();
    if (_currentAuthMethod != null) {
      _diagnostics.authMethodSucceeded = _currentAuthMethod!.name;
    }
    _eventController.add(SSHEventAuthMethodSucceeded(
      method: _currentAuthMethod?.name ?? 'unknown',
    ));
    _eventController.add(const SSHEventAuthenticated());
    _authenticated.complete();
    onAuthenticated?.call();
    _keepAlive?.start();
  }

  void _handleUserauthFailure(Uint8List payload) {
    final message = SSH_Message_Userauth_Failure.decode(payload);
    printTrace?.call('<- $socket: $message');
    printDebug?.call('SSHClient._handleUserauthFailure');
    if (_signInOver) {
      printDebug?.call('SSHClient: ignoring USERAUTH_FAILURE after the sign-in');
      return;
    }
    _eventController.add(SSHEventAuthMethodFailed(
      method: _currentAuthMethod?.name ?? 'unknown',
    ));
    // Which ways it takes from here on. (The list was read and dropped, and
    // the client went through what it had in an order of its own: a
    // password went to a server that had just said it takes only keys.)
    _serverTakes = List.unmodifiable(message.methodsLeft);
    // A key that was one step of several has signed in: its other ways of
    // signing are of no use any more.
    if (message.partialSuccess) _waysLeft.clear();
    _tryNextAuthMethod();
  }

  void _handleUserauthIntermidiate(Uint8List payload) {
    printDebug?.call('SSHClient._handleUserauthIntermidiate');
    if (_signInOver) {
      printDebug?.call('SSHClient: ignoring message 60 after the sign-in');
      return;
    }

    switch (_currentAuthMethod) {
      case SSHAuthMethod.publicKey:
        return _handleUserauthPkOk(payload);
      case SSHAuthMethod.password:
        return _catch(() => _handleUserauthPasswordChangeRequest(payload));
      case SSHAuthMethod.keyboardInteractive:
        return _catch(() => _handleUserauthInfoRequest(payload));
      default:
        printDebug?.call('unknown auth method: $_currentAuthMethod');
    }
  }

  /// The server's yes to the question about a key (RFC 4252, 7): the key
  /// signs now, and its signature goes to the server.
  ///
  /// The yes is taken for the key it names. One that names another key than
  /// the one asked about is no yes to this one: nothing is signed, and the
  /// next key or way is tried. The kind of signature it names is not held
  /// against it: a server may put the key's own kind there, "ssh-rsa" where
  /// "rsa-sha2-256" was asked. A yes that comes with no question open (a
  /// second one, or one after the sign-in has ended) is passed over, so a
  /// key signs once for each time it was asked about.
  void _handleUserauthPkOk(Uint8List payload) {
    final message = SSH_Message_Userauth_PkOk.decode(payload);
    printTrace?.call('<- $socket: $message');

    final keyPair = _keyAsked;
    _keyAsked = null;
    if (keyPair == null || _authenticated.isCompleted) {
      printDebug?.call('SSHClient: ignoring USERAUTH_PK_OK with no question open');
      return;
    }
    if (!message.publicKey.equals(keyPair.toPublicKey().encode())) {
      printDebug?.call('SSHClient: USERAUTH_PK_OK names another key than the one asked about');
      return _tryNextAuthMethod();
    }
    _signInWithKey(keyPair);
  }

  Future<void> _handleUserauthPasswordChangeRequest(Uint8List payload) async {
    printDebug?.call('SSHClient._handleUserauthPasswordChangeRequest');
    final message = SSH_Message_Userauth_Passwd_ChangeReq.decode(payload);
    printTrace?.call('<- $socket: $message');

    final attempt = _authAttemptCount;
    // No handler (the app sets none): the next way of signing in, as a
    // handler that answers nothing does (dartssh2 #253). It threw before, and
    // a server asking for a new password (an expired one) ended the
    // connection with an internal error.
    final response = await onChangePasswordRequest?.call(message.prompt);
    if (_signInOver || _authAttemptCount != attempt || _currentAuthMethod != SSHAuthMethod.password) {
      return;
    }
    if (response == null) return _tryNextAuthMethod();

    _sendMessage(SSH_Message_Userauth_Request.newPassword(
      user: username,
      oldPassword: response.oldPassword,
      newPassword: response.newPassword,
    ));
  }

  Future<void> _handleUserauthInfoRequest(Uint8List payload) async {
    printDebug?.call('SSHClient._handleUserauthInfoRequest');
    final message = SSH_Message_Userauth_InfoRequest.decode(payload);
    printTrace?.call('<- $socket: $message');

    // Enforce max keyboard-interactive rounds.
    _keyboardInteractiveRounds++;
    if (_keyboardInteractiveRounds > _maxKeyboardInteractiveRounds) {
      printDebug?.call(
        'Keyboard-interactive round limit '
        '($_maxKeyboardInteractiveRounds) exceeded, rejecting',
      );
      return _tryNextAuthMethod();
    }

    // Reject requests with an excessive number of prompts.
    if (message.prompts.length > _maxPromptsPerRequest) {
      printDebug?.call(
        'Keyboard-interactive prompt count ${message.prompts.length} '
        'exceeds limit ($_maxPromptsPerRequest), rejecting',
      );
      return _tryNextAuthMethod();
    }

    final attempt = _authAttemptCount;
    final round = _keyboardInteractiveRounds;
    final responses = await onUserInfoRequest!(
      SSHUserInfoRequest(message.name, message.instruction, message.prompts),
    );
    if (_signInOver ||
        _authAttemptCount != attempt ||
        _currentAuthMethod != SSHAuthMethod.keyboardInteractive ||
        _keyboardInteractiveRounds != round) {
      return;
    }

    if (responses == null) return _tryNextAuthMethod();

    if (responses.length != message.prompts.length) {
      throw ArgumentError(
        'responses.length (${responses.length}) != message.prompts.length (${message.prompts.length})',
      );
    }

    _sendMessage(SSH_Message_Userauth_InfoResponse(responses: responses));
  }

  void _handleUserauthBanner(Uint8List payload) {
    final message = SSH_Message_Userauth_Banner.decode(payload);
    printDebug?.call('<- $socket: $message');
    onUserauthBanner?.call(message.message);
  }

  void _handleGlobalRequest(Uint8List payload) {
    final message = SSH_Message_Global_Request.decode(payload);
    printTrace?.call('<- $socket: $message');

    // Currently we don't support any global requests on the client side.
    if (message.wantReply) {
      _sendMessage(SSH_Message_Request_Failure());
    }
  }

  // void _handleGlobalRequestHostkey(SSH_Message_Global_Request request) {
  //   printDebug?.call('SSHClient._handleGlobalRequestHostkey');
  //   // sendMessage(SSH_Message_Request_Success.e
  //   if (onHostKeys != null) {
  //     // onHostKeys(request.hostKeyAlgorithms);
  //   }
  // }

  void _handleGlobalRequestSuccess(Uint8List payload) {
    final message = SSH_Message_Request_Success.decode(payload);
    printTrace?.call('<- $socket: $message');
    _globalReply(message);
  }

  void _handleGlobalRequestFailure(Uint8List payload) {
    final message = SSH_Message_Request_Failure.decode(payload);
    printTrace?.call('<- $socket: $message');
    _globalReply(message);
  }

  void _handleChannelOpen(Uint8List payload) {
    final message = SSH_Message_Channel_Open.decode(payload);
    printTrace?.call('<- $socket: $message');

    // The connection protocol only exists AFTER successful user-auth
    // (RFC 4254). Accepting a server-initiated channel earlier let an
    // unauthenticated peer reach real capability: `auth-agent@openssh.com`
    // hands it the user's forwarded SSH agent (and with it, the ability to
    // sign authentication challenges for every host that agent unlocks),
    // while `x11` and `forwarded-tcpip` open sockets on the user's machine.
    // Refuse until we are authenticated.
    if (!_authenticated.isCompleted) {
      printDebug?.call(
          'SSHClient: refusing channel open "${message.channelType}" '
          'before authentication');
      _sendMessage(SSH_Message_Channel_Open_Failure(
        recipientChannel: message.senderChannel,
        reasonCode:
            SSH_Message_Channel_Open_Failure.codeAdministrativelyProhibited,
        description: 'channel opened before authentication',
      ));
      return;
    }

    switch (message.channelType) {
      case 'forwarded-tcpip':
        return _handleForwardedTcpipChannelOpen(message);
      case 'x11':
        return _handleX11ChannelOpen(message);
      case 'auth-agent@openssh.com':
        return _handleAgentChannelOpen(message);
    }

    printDebug?.call('unknown channelType: ${message.channelType}');
    final reply = SSH_Message_Channel_Open_Failure(
      recipientChannel: message.senderChannel,
      reasonCode: SSH_Message_Channel_Open_Failure.codeUnknownChannelType,
      description: 'unknown channel type: ${message.channelType}',
    );
    _sendMessage(reply);
  }

  void _handleForwardedTcpipChannelOpen(SSH_Message_Channel_Open message) {
    printDebug?.call('SSHClient._handleTcpipForwardChannelOpen');

    final remoteForward = _findRemoteForward(message.host!, message.port!);

    if (remoteForward == null) {
      printDebug?.call('unknown remote forward: $message');
      final reply = SSH_Message_Channel_Open_Failure(
        recipientChannel: message.senderChannel,
        reasonCode: SSH_Message_Channel_Open_Failure.codeUnknownChannelType,
        description: 'unknown remote forward: $message',
      );
      _sendMessage(reply);
      return;
    }

    if (remoteForward.filter != null) {
      if (!remoteForward.filter!(message.host!, message.port!)) {
        printDebug?.call('remote forward rejected by filter: $message');
        final reply = SSH_Message_Channel_Open_Failure(
          recipientChannel: message.senderChannel,
          reasonCode: 1, // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
          description: 'rejected by filter',
        );
        _sendMessage(reply);
        return;
      }
    }

    final localChannelId = _channelIdAllocator.allocate();

    final confirmation = SSH_Message_Channel_Confirmation(
      recipientChannel: message.senderChannel,
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      data: Uint8List(0),
    );

    _sendMessage(confirmation);

    final channelController = _acceptChannel(
      localChannelId: localChannelId,
      remoteChannelId: message.senderChannel,
      remoteInitialWindowSize: message.initialWindowSize,
      remoteMaximumPacketSize: message.maximumPacketSize,
    );

    remoteForward._connections.add(
      SSHForwardChannel(channelController.channel),
    );
  }

  void _handleX11ChannelOpen(SSH_Message_Channel_Open message) {
    printDebug?.call('SSHClient._handleX11ChannelOpen');

    void refuse(String why) {
      printDebug?.call('SSHClient: refusing x11 channel: $why');
      _sendMessage(SSH_Message_Channel_Open_Failure(
        recipientChannel: message.senderChannel,
        reasonCode:
            SSH_Message_Channel_Open_Failure.codeAdministrativelyProhibited,
        description: why,
      ));
    }

    if (onX11Forward == null) {
      return refuse('x11 forwarding not enabled');
    }

    // Only on a connection that asked for X11 forwarding, on a session that
    // is still open and was not refused it. A server that opens one anyway
    // would otherwise reach the user's X display through the handler.
    if (!_channels.values.any((channel) => channel.asksForX11)) {
      return refuse('x11 forwarding not requested');
    }

    final filter = x11Filter;
    if (filter != null) {
      bool taken;
      try {
        taken = filter(message.originatorIP ?? '', message.originatorPort ?? 0);
      } catch (e) {
        printDebug?.call('SSHClient: x11Filter threw: $e');
        taken = false;
      }
      if (!taken) return refuse('rejected by filter');
    }

    final localChannelId = _channelIdAllocator.allocate();

    final confirmation = SSH_Message_Channel_Confirmation(
      recipientChannel: message.senderChannel,
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      data: Uint8List(0),
    );

    _sendMessage(confirmation);

    final channelController = _acceptChannel(
      localChannelId: localChannelId,
      remoteChannelId: message.senderChannel,
      remoteInitialWindowSize: message.initialWindowSize,
      remoteMaximumPacketSize: message.maximumPacketSize,
    );

    onX11Forward!(
      SSHX11Channel(
        channelController.channel,
        originatorIP: message.originatorIP ?? '',
        originatorPort: message.originatorPort ?? 0,
      ),
    );
  }

  /// An agent channel the server opens is taken only where a session of
  /// this connection asked for agent forwarding and the server set it up
  /// ([_agentForwardingGiven]), as an X11 channel only where a session asked
  /// for X11. A connection whose sessions never asked (one that opens only
  /// SFTP or forwards), or whose server said no, is not made to sign for
  /// the server.
  void _handleAgentChannelOpen(SSH_Message_Channel_Open message) {
    final handler = agentHandler;
    if (handler == null || !_agentForwardingGiven) {
      final reply = SSH_Message_Channel_Open_Failure(
        recipientChannel: message.senderChannel,
        reasonCode:
            SSH_Message_Channel_Open_Failure.codeAdministrativelyProhibited,
        description: handler == null ? 'agent forwarding not enabled' : 'agent forwarding not requested',
      );
      _sendMessage(reply);
      return;
    }

    final localChannelId = _channelIdAllocator.allocate();
    final confirmation = SSH_Message_Channel_Confirmation(
      recipientChannel: message.senderChannel,
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      data: Uint8List(0),
    );
    _sendMessage(confirmation);

    final channelController = _acceptChannel(
      localChannelId: localChannelId,
      remoteChannelId: message.senderChannel,
      remoteInitialWindowSize: message.initialWindowSize,
      remoteMaximumPacketSize: message.maximumPacketSize,
    );

    SSHAgentChannel(
      channelController.channel,
      handler,
      printDebug: printDebug,
    );
  }

  /// Finds a remote forward that matches the given host and port.
  SSHRemoteForward? _findRemoteForward(String host, int port) {
    final result = _remoteForwards.where(
      (forward) => forward.host == host && forward.port == port,
    );
    return result.isEmpty ? null : result.first;
  }

  void _handleChannelConfirmation(Uint8List payload) {
    final message = SSH_Message_Channel_Confirmation.decode(payload);
    printTrace?.call('<- $socket: $message');
    // Only for a channel this side asked for and has not heard about yet. Any
    // other confirmation is the server's own idea: each one made a channel,
    // with no limit (200,000 of them added 144 MB to the app), and one could
    // take the place of a channel that was open.
    if (!_channelOpenReplyWaiters.containsKey(message.recipientChannel)) {
      printDebug?.call('SSHClient: a confirmation for no open that is waiting: ${message.recipientChannel}');
      return;
    }
    // Register the channel synchronously BEFORE completing the future.
    // CHANNEL_DATA for this channel may arrive in the same TCP segment as
    // the CONFIRMATION. If we defer registration to the async continuation
    // of _waitChannelOpen, that data hits _handleChannelData while
    // _channels[id] is still null and is silently dropped.
    _acceptChannel(
      localChannelId: message.recipientChannel,
      remoteChannelId: message.senderChannel,
      remoteInitialWindowSize: message.initialWindowSize,
      remoteMaximumPacketSize: message.maximumPacketSize,
    );
    _eventController.add(SSHEventChannelOpened(
      channelType: 'session',
      channelId: message.recipientChannel,
    ));
    _dispatchChannelOpenReply(message.recipientChannel, message);
  }

  void _handleChannelOpenFailure(Uint8List payload) {
    final message = SSH_Message_Channel_Open_Failure.decode(payload);
    printTrace?.call('<- $socket: $message');
    _dispatchChannelOpenReply(message.recipientChannel, message);
  }

  void _handleChannelWindowAdjust(Uint8List payload) {
    final message = SSH_Message_Channel_Window_Adjust.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelRequest(Uint8List payload) {
    final message = SSH_Message_Channel_Request.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelSuccess(Uint8List payload) {
    final message = SSH_Message_Channel_Success.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelFailure(Uint8List payload) {
    final message = SSH_Message_Channel_Failure.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelData(Uint8List payload) {
    final message = SSH_Message_Channel_Data.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelExtendedData(Uint8List payload) {
    final message = SSH_Message_Channel_Extended_Data.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelEOF(Uint8List payload) {
    final message = SSH_Message_Channel_EOF.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelClose(Uint8List payload) {
    final message = SSH_Message_Channel_Close.decode(payload);
    printTrace?.call('<- $socket: $message');
    final channel = _channels[message.recipientChannel];
    if (channel != null) {
      channel.handleMessage(message);
      _channels.remove(message.recipientChannel);
      _channelIdAllocator.release(message.recipientChannel);
      _eventController.add(SSHEventChannelClosed(
        channelId: message.recipientChannel,
      ));
    }
  }

  void _requestAuthentication() {
    printDebug?.call('SSHClient._requestAuthentication');
    _serviceRequestSent = true;
    _sendMessage(SSH_Message_Service_Request('ssh-userauth'));
  }

  void _startAuthentication() {
    printDebug?.call('SSHClient._startAuthentication');
    _authenticationStarted = true;

    if (identities != null && identities!.isNotEmpty) {
      _authMethodsLeft.add(SSHAuthMethod.publicKey);
    }

    if (onPasswordRequest != null) {
      _authMethodsLeft.add(SSHAuthMethod.password);
    }

    if (onUserInfoRequest != null) {
      _authMethodsLeft.add(SSHAuthMethod.keyboardInteractive);
    }

    _eventController.add(SSHEventAuthStarted(
      availableMethods: [SSHAuthMethod.none.name, ..._authMethodsLeft.map((m) => m.name)],
    ));

    // Asked first of all, with the way called "none": which ways the server
    // takes. Nothing is offered with the question; a server answers it with
    // its list, or lets in with it where it lets everybody in. (It was
    // asked last, after every key and the password had been sent, where it
    // also counts as one more failed try on a server that counts them.)
    _currentAuthMethod = SSHAuthMethod.none;
    _authWithNone();
  }

  /// Whether the server takes [way], by what it said last.
  bool _serverTakesWay(SSHAuthMethod way) => _serverTakes.contains(way.name);

  /// [way] is being tried: its request goes to the server now.
  void _trying(SSHAuthMethod way) {
    if (!_methodsTried.contains(way.name)) _methodsTried.add(way.name);
  }

  SSHAuthFailError _signInFailed(String message) => SSHAuthFailError(
        message,
        methodsTried: List.unmodifiable(_methodsTried),
        serverTakes: _serverTakes,
        keysPassedOver: List.unmodifiable(_keysPassedOver),
        serverSignatureAlgorithms: _transport.serverSignatureAlgorithms,
      );

  /// The sign-in is over (it succeeded, or failed and was said), or the
  /// connection has ended: nothing of it runs any more. A key that signs
  /// slowly (a security key waiting for a touch, an agent that asks) can
  /// finish after the server closed the connection; its signature is then
  /// not sent, and no other way of signing in is tried (a password asked
  /// for a connection that is gone, a sign-in ended a second time).
  bool get _signInOver => _authenticated.isCompleted || isClosed;

  void _tryNextAuthMethod() {
    printDebug?.call('SSHClient._tryNextAuthenticationMethod');
    if (_signInOver) return;

    _authAttemptCount++;
    if (_authAttemptCount > _maxAuthAttempts) {
      return _authenticated.completeError(
        _signInFailed('Max authentication attempts ($_maxAuthAttempts) exceeded'),
        StackTrace.current,
      );
    }

    // The first way this client still has something for that the server
    // takes: the next key while it takes keys, then the password, then its
    // questions. A way it does not take now stays for a later step, where a
    // server asks for more than one and names the next after each.
    for (final way in _authMethodsLeft.toList()) {
      if (!_serverTakesWay(way)) continue;
      SSHKeyPair? keyPair;
      if (way == SSHAuthMethod.publicKey) {
        // (Keys are a way for as long as there is another key, or another
        // way for a key to sign, that the server can be asked about.)
        keyPair = _nextKeyToAskAbout();
        if (keyPair == null) continue;
      } else {
        _authMethodsLeft.remove(way);
      }
      _currentAuthMethod = way;
      printDebug?.call('_currentAuthMethod = $_currentAuthMethod');
      switch (way) {
        case SSHAuthMethod.none:
          // (Asked once, first of all, and never among what is left.)
          continue;
        case SSHAuthMethod.password:
          return _catch(() => _authWithPassword());
        case SSHAuthMethod.publicKey:
          return _authWithPublicKey(keyPair!);
        case SSHAuthMethod.keyboardInteractive:
          return _authWithKeyboardInteractive();
      }
    }

    // Nothing is left that the server takes.
    return _authenticated.completeError(_signInFailed('All authentication methods failed'), StackTrace.current);
  }

  void _authWithNone() {
    printDebug?.call('SSHClient._authWithNone');
    _diagnostics.authMethodsTried.add('none');
    _eventController.add(const SSHEventAuthMethodAttempted(method: 'none'));
    _sendMessage(SSH_Message_Userauth_Request.none(user: username));
  }

  Future<void> _authWithPassword() async {
    printDebug?.call('SSHClient._authWithPassword');
    _diagnostics.authMethodsTried.add('password');
    _eventController.add(const SSHEventAuthMethodAttempted(method: 'password'));

    final attempt = _authAttemptCount;
    final password = await onPasswordRequest!();
    if (_signInOver || _authAttemptCount != attempt || _currentAuthMethod != SSHAuthMethod.password) {
      return;
    }
    if (password == null) {
      _tryNextAuthMethod();
      return;
    }

    _trying(SSHAuthMethod.password);
    _sendMessage(
      SSH_Message_Userauth_Request.password(user: username, password: password),
    );
  }

  /// The next key the server is to be asked about, as it would sign in to
  /// this server, or null where no key is left. A key that cannot sign in
  /// to this server is passed over on the way ([_waysToSignInWith]), and
  /// its kind kept for what a refusal says.
  SSHKeyPair? _nextKeyToAskAbout() {
    while (_waysLeft.isEmpty && _keyPairsLeft.isNotEmpty) {
      final keyPair = _keyPairsLeft.removeFirst();
      final ways = _waysToSignInWith(keyPair);
      if (ways.isEmpty) {
        printDebug?.call(
          'SSHClient: a key (${keyPair.name}) is passed over: the server takes no kind of signature it may make here',
        );
        _keysPassedOver.add(keyPair.name);
      }
      _waysLeft.addAll(ways);
    }
    return _waysLeft.isEmpty ? null : _waysLeft.removeFirst();
  }

  /// The ways [keyPair] may sign in to this server, the one the server is
  /// asked about first first.
  ///
  /// A key signs in one way, but for an RSA key, which makes three kinds of
  /// signature (RFC 8332): of those, this client may make
  /// [SSHAlgorithms.rsaSignatures], and would rather make them in that
  /// order. Where the server has said which kinds it takes
  /// ([serverSignatureAlgorithms]), the key signs with the first of them
  /// that the server takes, and is not asked about at all where it takes
  /// none: the server has said that it would refuse. Where the server has
  /// not said, the key is asked about with SHA-256, as it always was (a
  /// server that knows of SHA-2 takes it), and then, where this client may
  /// make it, with the first kind, with SHA-1, which is all that a server
  /// from before 2016 knows. It is not asked about with SHA-512 as well: a
  /// question a server refuses is one of the tries it allows.
  ///
  /// (An RSA key signed with SHA-256 whatever the server had said. So it
  /// was refused by a server that takes only SHA-512, and by one that knows
  /// only the first kind, with nothing to say why.)
  List<SSHKeyPair> _waysToSignInWith(SSHKeyPair keyPair) {
    if (keyPair is! SSHRsaSignatureChoice) return [keyPair];
    final has = keyPair.rsaSignatureTypes;
    if (has.isEmpty) return [keyPair];
    final may = [
      for (final kind in algorithms.rsaSignatures)
        if (has.contains(kind)) kind,
    ];
    final takes = _transport.serverSignatureAlgorithms;
    final List<String> kinds;
    if (takes != null) {
      kinds = may.where(takes.contains).take(1).toList();
    } else {
      final withSha2 = may.where((kind) => kind != SSHRsaSignatureType.sha1);
      kinds = [
        if (withSha2.contains(SSHRsaSignatureType.sha256)) SSHRsaSignatureType.sha256 else ...withSha2.take(1),
        if (may.contains(SSHRsaSignatureType.sha1)) SSHRsaSignatureType.sha1,
      ];
    }
    return [for (final kind in kinds) keyPair.signingAsRsa(kind)];
  }

  /// Asks the server whether it would take [keyPair], with no signature
  /// (RFC 4252, 7). The key signs once the server has said yes
  /// ([_handleUserauthPkOk]), and is passed over where it says no.
  ///
  /// (The question was never asked: the key signed at once, and its
  /// signature went with the request. So every key a client had signed for
  /// every server that takes keys at all, a hardware key was touched and an
  /// agent asked for each of them, and the server refused most.)
  void _authWithPublicKey(SSHKeyPair keyPair) {
    printDebug?.call('SSHClient._authWithPublicKey');
    _diagnostics.authMethodsTried.add('publickey');

    _eventController.add(SSHEventAuthMethodAttempted(
      method: 'publickey',
      identityHint: keyPair.type,
    ));

    _keyAsked = keyPair;
    _trying(SSHAuthMethod.publicKey);
    _sendMessage(
      SSH_Message_Userauth_Request.publicKey(
        username: username,
        publicKeyAlgorithm: keyPair.type,
        publicKey: keyPair.toPublicKey().encode(),
        signature: null,
      ),
    );
  }

  /// Signs in with [keyPair], which the server has said it takes: the key
  /// signs what binds its signature to this connection, and the request
  /// goes out with it.
  void _signInWithKey(SSHKeyPair keyPair) {
    final challenge = _transport.composeChallenge(
      username: username,
      service: 'ssh-connection',
      publicKeyAlgorithm: keyPair.type,
      publicKey: keyPair.toPublicKey().encode(),
    );

    // Use the async sign path so agent-backed / FIDO2 keys can do
    // socket IO before producing a signature. Software keys override
    // [SSHKeyPair.signAsync] to a synchronous return, so the await
    // is effectively free for the in-process case.
    final attempt = _authAttemptCount;
    keyPair.signAsync(challenge).then((sig) {
      if (_signInOver || _authAttemptCount != attempt || _currentAuthMethod != SSHAuthMethod.publicKey) {
        return;
      }
      _sendMessage(
        SSH_Message_Userauth_Request.publicKey(
          username: username,
          publicKeyAlgorithm: keyPair.type,
          publicKey: keyPair.toPublicKey().encode(),
          signature: sig.encode(),
        ),
      );
    }).catchError((Object error, StackTrace stack) {
      if (_signInOver || _authAttemptCount != attempt || _currentAuthMethod != SSHAuthMethod.publicKey) {
        return;
      }
      // A user-cancelled touch prompt, or an optional software identity that
      // couldn't sign, shouldn't tear down the whole connection - fall
      // through to the next identity/method.
      //
      // But a hard abort from an agent / hardware token (SSHAuthAbortError:
      // dead agent socket, transport failure) MUST surface instead of being
      // swallowed. Silently downgrading to the next method would both hide a
      // broken token from the user AND risk sending a password to a server
      // the user intended to authenticate to with the hardware key alone.
      // Fail closed on a hard abort.
      if (error is SSHAuthAbortError) {
        if (!_authenticated.isCompleted) {
          _authenticated.completeError(error, stack);
        }
        return;
      }
      // So must a key that could not make a signature of its own (the
      // numbers of an RSA key do not fit each other, or its signature came
      // out wrong and was held back): the sign-in ends, saying that. Its
      // person is to be told that the key is no good, and it was passed
      // over without a word, which read as a sign-in the server refused.
      if (error is SSHKeySignError) {
        if (!_authenticated.isCompleted) {
          _authenticated.completeError(
            SSHAuthAbortError('The key could not sign', error),
            stack,
          );
        }
        return;
      }
      printDebug?.call('SSHClient._authWithPublicKey sign error: $error');
      _tryNextAuthMethod();
    });
  }

  void _authWithKeyboardInteractive() {
    printDebug?.call('SSHClient._authWithKeyboardInteractive');
    _diagnostics.authMethodsTried.add('keyboard-interactive');
    _eventController.add(
      const SSHEventAuthMethodAttempted(method: 'keyboard-interactive'),
    );
    _trying(SSHAuthMethod.keyboardInteractive);
    _sendMessage(
      SSH_Message_Userauth_Request.keyboardInteractive(user: username),
    );
  }

  Future<SSHChannelController> _openSessionChannel() async {
    final localChannelId = _channelIdAllocator.allocate();

    final request = SSH_Message_Channel_Open.session(
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
    );
    _sendMessage(request);

    return await _waitChannelOpen(localChannelId);
  }

  Future<SSHChannelController> _openForwardLocalChannel(
    String bindAddress,
    int bindPort,
    String remoteAddress,
    int remotePort,
  ) async {
    final localChannelId = _channelIdAllocator.allocate();

    final request = SSH_Message_Channel_Open.directTcpip(
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      host: remoteAddress,
      port: remotePort,
      originatorIP: bindAddress,
      originatorPort: bindPort,
    );
    _sendMessage(request);

    return await _waitChannelOpen(localChannelId);
  }

  Future<SSHChannelController> _openForwardLocalUnixChannel(
    String socketPath,
  ) async {
    final localChannelId = _channelIdAllocator.allocate();

    final request = SSH_Message_Channel_Open.directStreamLocal(
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      socketPath: socketPath,
    );
    _sendMessage(request);

    return await _waitChannelOpen(localChannelId);
  }

  Future<SSHChannelController> _waitChannelOpen(
    SSHChannelId localChannelId,
  ) async {
    final message = await _waitChannelOpenReply(localChannelId);
    if (message is SSH_Message_Channel_Open_Failure) {
      // A channel the server refused is none: its number is free again. It
      // was kept for as long as the connection lasted, and after 65,535
      // refusals (a forward to a database that is down, tried again every
      // second, gets there in a day) the connection could open nothing.
      _channelIdAllocator.release(localChannelId);
      throw SSHChannelOpenError(message.reasonCode, message.description);
    }

    // Channel was already registered synchronously in _handleChannelConfirmation.
    return _channels[localChannelId]!;
  }

  SSHChannelController _acceptChannel({
    required SSHChannelId localChannelId,
    required SSHChannelId remoteChannelId,
    required int remoteInitialWindowSize,
    required int remoteMaximumPacketSize,
  }) {
    final channelController = SSHChannelController(
      localId: localChannelId,
      localInitialWindowSize: _initialWindowSize,
      localMaximumPacketSize: _maximumPacketSize,
      remoteId: remoteChannelId,
      remoteInitialWindowSize: remoteInitialWindowSize,
      remoteMaximumPacketSize:
          remoteMaximumPacketSize < _minRemoteMaximumPacketSize
              ? _minRemoteMaximumPacketSize
              : remoteMaximumPacketSize,
      sendMessage: _sendMessage,
      drainSocket: _transport.drainSocket,
      printDebug: printDebug,
    );

    _channels[localChannelId] = channelController;
    return channelController;
  }

  Future<SSHMessage> _waitChannelOpenReply(SSHChannelId id) async {
    if (_channelOpenReplyWaiters.containsKey(id)) {
      printDebug?.call('_waitChannelOpenReply: already waiting for $id');
      return _channelOpenReplyWaiters[id]!.future;
    }
    final replyCompleter = Completer<SSHMessage>();
    _channelOpenReplyWaiters[id] = replyCompleter;
    return replyCompleter.future;
  }

  void _dispatchChannelOpenReply(SSHChannelId id, SSHMessage message) {
    if (!_channelOpenReplyWaiters.containsKey(id)) {
      printDebug?.call('_dispatchChannelOpenReply: no pending request for $id');
      return;
    }
    final replyCompleter = _channelOpenReplyWaiters.remove(id)!;
    replyCompleter.complete(message);
  }
}

class SSHRemoteForward {
  final String host;

  final int port;

  final SSHRemoteConnectionFilter? filter;

  SSHRemoteForward(this._client, this.host, this.port, this.filter);

  final SSHClient _client;

  final _connections = StreamController<SSHForwardChannel>();

  Stream<SSHForwardChannel> get connections => _connections.stream;

  /// Stops the forward: no more connections are handed out, and the server
  /// is asked to stop listening. Its answer is not waited for, so what
  /// becomes of the question is nobody's to catch: on a connection that has
  /// ended, or ends before the answer, there is nothing left to stop there,
  /// and that is no error of the close. (Whoever wants the answer asks
  /// [SSHClient.cancelForwardRemote] and waits for it.)
  void close() {
    _connections.close();
    _client.cancelForwardRemote(this).ignore();
  }

  @override
  String toString() => 'SSHRemoteForward($host:$port)';
}
