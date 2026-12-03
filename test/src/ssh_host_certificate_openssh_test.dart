// SPDX-License-Identifier: MIT
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:zest_ssh_core/dartssh2.dart';

import 'real_openssh_server.dart';

/// Host certificates against a real OpenSSH server (the eighth of
/// tool/test_sshd.sh), which shows an Ed25519 and an RSA host certificate
/// that a host authority made there signed for 127.0.0.1 and localhost.
void main() {
  final server = RealOpenSshServer.hostCertificates();
  String? unavailable;

  setUpAll(() async {
    unavailable = await server.unavailable();
    if (unavailable == null && !File(server.hostAuthorityPath).existsSync()) {
      unavailable = 'the host authority of the test server is not there';
    }
  });

  Uint8List keyOf(String path) => base64.decode(File(path).readAsStringSync().trim().split(RegExp(r'\s+'))[1]);

  /// Signs in with [trust] and the kinds of host key [hostkey], and runs a
  /// command: what the certificate handler was given, the kind agreed on,
  /// and how it ended (null where the command ran).
  Future<({List<(String, Uint8List, SSHHostCertificateCheck)> asked, List<String> plain, String? agreed, Object? failed})>
      signIn(SSHHostCertificateTrust? trust, {List<SSHHostkeyType>? hostkey, bool accept = true}) async {
    final asked = <(String, Uint8List, SSHHostCertificateCheck)>[];
    final plain = <String>[];
    final client = SSHClient(
      await SSHSocket.connect(server.host, server.port, timeout: const Duration(seconds: 5)),
      username: server.user,
      algorithms: hostkey == null ? const SSHAlgorithms() : SSHAlgorithms(hostkey: hostkey),
      identities: SSHKeyPair.fromPem(File(server.keyPath).readAsStringSync()),
      hostCertificates: trust,
      onVerifyHostKey: (type, key) {
        plain.add(type);
        return true;
      },
      onVerifyHostCertificate: (type, key, check) {
        asked.add((type, key, check));
        return accept && check.accepted;
      },
      keepAliveInterval: null,
    );
    addTearDown(client.close);
    Object? failed;
    try {
      final out = await client.run('echo certified').timeout(const Duration(seconds: 10));
      expect(utf8.decode(out).trim(), 'certified');
    } catch (e) {
      failed = e;
    }
    return (asked: asked, plain: plain, agreed: client.diagnostics.negotiatedHostKey, failed: failed);
  }

  SSHHostCertificateTrust trusted(String hostName, {List<Uint8List>? authorities}) => SSHHostCertificateTrust(
        authorities: authorities ?? [keyOf(server.hostAuthorityPath)],
        hostName: hostName,
      );

  test('an Ed25519 host certificate of the trusted authority is accepted', () async {
    if (unavailable != null) return markTestSkipped(unavailable!);
    final outcome = await signIn(trusted('127.0.0.1'));
    expect(outcome.failed, isNull);
    expect(outcome.agreed, 'ssh-ed25519-cert-v01@openssh.com');
    final (type, key, check) = outcome.asked.single;
    expect(type, 'ssh-ed25519');
    expect(key, keyOf('${server.dir}/hostcert/host_ed25519.pub'), reason: 'the certified key is the host key');
    expect(check.accepted, isTrue);
    expect(check.certificate.principals, ['127.0.0.1', 'localhost']);
    expect(check.certificate.keyId, 'zest_ssh_core test host_ed25519');
    expect(outcome.plain, isEmpty);
  });

  test('an RSA host certificate, the exchange signed with SHA-512', () async {
    if (unavailable != null) return markTestSkipped(unavailable!);
    final outcome = await signIn(trusted('localhost'),
        hostkey: const [SSHHostkeyType.rsaSha512, SSHHostkeyType.rsaSha256]);
    expect(outcome.failed, isNull);
    expect(outcome.agreed, 'rsa-sha2-512-cert-v01@openssh.com');
    final (type, key, check) = outcome.asked.single;
    expect(type, 'rsa-sha2-512');
    expect(key, keyOf('${server.dir}/hostcert/host_rsa.pub'));
    expect(check.accepted, isTrue);
  });

  test('reached by a name the certificate does not name: handed over, not accepted', () async {
    if (unavailable != null) return markTestSkipped(unavailable!);
    final outcome = await signIn(trusted('server.test.example'), accept: false);
    expect(outcome.asked.single.$3.problem, SSHHostCertificateProblem.wrongPrincipal);
    expect(outcome.failed, isNotNull, reason: 'the handler said no');
  });

  test('another authority: handed over, not accepted', () async {
    if (unavailable != null) return markTestSkipped(unavailable!);
    final other = keyOf('test/fixtures/host-certs/ca_other.pub');
    final outcome = await signIn(trusted('127.0.0.1', authorities: [other]), accept: false);
    expect(outcome.asked.single.$3.problem, SSHHostCertificateProblem.unknownAuthority);
  });

  test('with no authority trusted the same server is connected to by its plain key, as before', () async {
    if (unavailable != null) return markTestSkipped(unavailable!);
    final outcome = await signIn(null);
    expect(outcome.failed, isNull);
    expect(outcome.agreed, 'ssh-ed25519');
    expect(outcome.asked, isEmpty);
    expect(outcome.plain, ['ssh-ed25519']);
  });
}
