// SPDX-License-Identifier: MIT
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:zest_ssh_core/dartssh2.dart';
import 'package:zest_ssh_core/src/ssh_key_pair.dart' show OpenSSHRsaKeyPair;

import 'played_server.dart';

/// OpenSSH host certificates (PROTOCOL.certkeys): offered only where an
/// authority is trusted for the host, and a certificate the host shows
/// counts only where a trusted authority signed it, with a signature of a
/// kind that is taken, as a host certificate, for the name the host was
/// reached by, now, with no critical option, and the host signed the
/// exchange with the certified key.
///
/// The certificates are OpenSSH's own, made by ssh-keygen over the host
/// keys of test/fixtures (tool/make_host_cert_fixtures.sh).
void main() {
  Uint8List blobOf(String path) {
    final parts = File('test/fixtures/$path').readAsStringSync().trim().split(RegExp(r'\s+'));
    return base64.decode(parts[1]);
  }

  Uint8List cert(String name) => blobOf('host-certs/$name-cert.pub');
  Uint8List ca(String name) => blobOf('host-certs/$name.pub');

  SSHKeyPair pair(String path) => SSHKeyPair.fromPem(File('test/fixtures/$path').readAsStringSync()).single;

  final hostEd25519 = pair('ssh-ed25519/ssh_host_ed25519_key');
  final hostRsa = pair('ssh-rsa/ssh_host_rsa_key') as OpenSSHRsaKeyPair;
  final hostEcdsa = {
    for (final c in ['256', '384', '521']) c: pair('ecdsa-sha2-nistp$c/ssh_host_ecdsa_key'),
  };
  const name = 'server.test.example';

  SSHHostCertificateTrust trust({
    List<String> authorities = const ['ca_ed25519'],
    List<String> removed = const [],
    String hostName = name,
    DateTime? at,
    Duration skew = SSHHostCertificateTrust.defaultClockSkew,
  }) =>
      SSHHostCertificateTrust(
        authorities: [for (final a in authorities) ca(a)],
        removed: [for (final a in removed) ca(a)],
        hostName: hostName,
        clockSkew: skew,
        clock: at == null ? null : () => at,
      );

  group('reading a certificate', () {
    test('reads what ssh-keygen wrote', () {
      final c = SSHHostCertificate.parse(cert('ed25519'));
      expect(c.type, 'ssh-ed25519-cert-v01@openssh.com');
      expect(c.keyType, 'ssh-ed25519');
      expect(c.publicKey, hostEd25519.toPublicKey().encode(), reason: 'the certified key is the host\'s own key');
      expect(c.serial, BigInt.from(1001));
      expect(c.certificateType, SSHHostCertificate.kHostCertificateType);
      expect(c.keyId, 'ed25519');
      expect(c.principals, ['server.test.example', '10.50.0.10']);
      expect(c.validUntil, isNull, reason: 'forever');
      expect(c.authorityKey, ca('ca_ed25519'));
      expect(c.authorityFingerprint, 'SHA256:2YPP2Ppqa2Fyr/vj5nJSsclrXSEYKgOoCN0Dz6nuPRw',
          reason: 'as ssh-keygen -L prints it');
    });

    test('an RSA and the ECDSA certificates carry their host keys', () {
      expect(SSHHostCertificate.parse(cert('rsa')).publicKey, hostRsa.toPublicKey().encode());
      for (final c in ['256', '384', '521']) {
        expect(SSHHostCertificate.parse(cert('p$c')).publicKey, hostEcdsa[c]!.toPublicKey().encode());
      }
    });

    test('a window of time reads as its two ends', () {
      final c = SSHHostCertificate.parse(cert('window_2030'));
      expect(c.validFrom, DateTime.utc(2030, 1, 1));
      expect(c.validUntil, DateTime.utc(2030, 1, 2));
    });

    test('a plain key, a cut certificate and bytes after the signature are refused', () {
      expect(() => SSHHostCertificate.parse(hostEd25519.toPublicKey().encode()), throwsFormatException);
      final whole = cert('ed25519');
      expect(() => SSHHostCertificate.parse(Uint8List.sublistView(whole, 0, whole.length - 1)), throwsFormatException);
      expect(() => SSHHostCertificate.parse(Uint8List.fromList([...whole, 0])), throwsFormatException);
    });
  });

  group('what a certificate comes to', () {
    SSHHostCertificateProblem? problemOf(String certificate, SSHHostCertificateTrust t) =>
        SSHHostCertificate.parse(cert(certificate)).check(t).problem;

    test('a good one counts, for every kind of host key', () {
      for (final c in ['ed25519', 'rsa', 'p256', 'p384', 'p521']) {
        expect(problemOf(c, trust()), isNull, reason: c);
      }
    });

    test('by its address as well as its name', () {
      expect(problemOf('ed25519', trust(hostName: '10.50.0.10')), isNull);
    });

    test('signed by an RSA authority with SHA-2, and by an ECDSA one', () {
      expect(problemOf('by_rsa_sha512', trust(authorities: ['ca_rsa'])), isNull);
      expect(problemOf('by_rsa_sha256', trust(authorities: ['ca_rsa'])), isNull);
      expect(problemOf('by_p384', trust(authorities: ['ca_p384'])), isNull);
    });

    test('an authority\'s signature with SHA-1 is not taken', () {
      expect(problemOf('by_rsa_sha1', trust(authorities: ['ca_rsa'])), SSHHostCertificateProblem.weakSignature);
    });

    test('another authority than those trusted', () {
      expect(problemOf('other_ca', trust()), SSHHostCertificateProblem.unknownAuthority);
      expect(problemOf('ed25519', trust(authorities: ['ca_other'])), SSHHostCertificateProblem.unknownAuthority);
      expect(problemOf('ed25519', trust(authorities: [])), SSHHostCertificateProblem.unknownAuthority);
    });

    test('an authority that was removed, even where it is also trusted', () {
      expect(problemOf('ed25519', trust(authorities: [], removed: ['ca_ed25519'])),
          SSHHostCertificateProblem.removedAuthority);
      expect(problemOf('ed25519', trust(removed: ['ca_ed25519'])), SSHHostCertificateProblem.removedAuthority);
    });

    test('a user\'s certificate shown as a host\'s', () {
      expect(problemOf('user_cert', trust()), SSHHostCertificateProblem.notHostCertificate);
    });

    test('ended, and not started', () {
      expect(problemOf('expired', trust()), SSHHostCertificateProblem.expired);
      expect(problemOf('not_yet', trust()), SSHHostCertificateProblem.notYetValid);
    });

    test('five minutes either way of its window, and no more', () {
      final from = DateTime.utc(2030, 1, 1);
      final until = DateTime.utc(2030, 1, 2);
      SSHHostCertificateProblem? at(DateTime t) => problemOf('window_2030', trust(at: t));
      expect(at(from.add(const Duration(hours: 1))), isNull);
      expect(at(from.subtract(const Duration(minutes: 5))), isNull);
      expect(at(from.subtract(const Duration(minutes: 5, seconds: 1))), SSHHostCertificateProblem.notYetValid);
      expect(at(until.add(const Duration(minutes: 4, seconds: 59))), isNull);
      expect(at(until.add(const Duration(minutes: 5))), SSHHostCertificateProblem.expired);
      // With no skew, exactly OpenSSH's window: from its start, up to and
      // not including its end.
      SSHHostCertificateProblem? exact(DateTime t) => problemOf('window_2030', trust(at: t, skew: Duration.zero));
      expect(exact(from), isNull);
      expect(exact(from.subtract(const Duration(seconds: 1))), SSHHostCertificateProblem.notYetValid);
      expect(exact(until.subtract(const Duration(seconds: 1))), isNull);
      expect(exact(until), SSHHostCertificateProblem.expired);
    });

    test('the name the host was reached by, exactly', () {
      expect(problemOf('wrong_principal', trust()), SSHHostCertificateProblem.wrongPrincipal);
      for (final other in ['SERVER.test.example', 'server.test.example.', 'test.example', '*.test.example', 'server']) {
        expect(problemOf('ed25519', trust(hostName: other)), SSHHostCertificateProblem.wrongPrincipal, reason: other);
      }
    });

    test('no principals: a certificate for any host is not taken', () {
      expect(problemOf('no_principals', trust()), SSHHostCertificateProblem.noPrincipals);
    });

    test('a critical option', () {
      final check = SSHHostCertificate.parse(cert('critical')).check(trust());
      expect(check.problem, SSHHostCertificateProblem.criticalOption);
      expect(check.detail, 'verify-required');
    });

    test('an extension is passed over', () {
      expect(problemOf('extension', trust()), isNull);
    });

    test('a certificate changed after it was signed', () {
      // The last byte of the serial (after the type, the nonce and the key,
      // each a string of 32 bytes) and a principal's letter.
      final c = SSHHostCertificate.parse(cert('ed25519'));
      for (final at in [
        3 * (4 + 32) + 7,
        _find(cert('ed25519'), utf8.encode('server.test.example')),
      ]) {
        final changed = Uint8List.fromList(cert('ed25519'));
        changed[at] ^= 0x01;
        expect(SSHHostCertificate.parse(changed).check(trust()).problem, SSHHostCertificateProblem.badSignature);
      }
      expect(c.check(trust()).accepted, isTrue);
    });

    test('authority keys that are taken, and those that are not', () {
      for (final a in ['ca_ed25519', 'ca_rsa', 'ca_p384']) {
        expect(SSHHostCertificate.authorityKeyProblem(ca(a)), isNull, reason: a);
      }
      expect(SSHHostCertificate.authorityKeyProblem(cert('ed25519')), isNotNull, reason: 'a certificate');
      expect(SSHHostCertificate.authorityKeyProblem(Uint8List.fromList([0, 0, 0, 3, 1, 2, 3])), isNotNull);
      final short = pair('ssh-rsa/short_rsa_768_key').toPublicKey().encode();
      expect(SSHHostCertificate.authorityKeyProblem(short), contains('2048'));
    });
  });

  group('a connection', () {
    const plainKinds = [
      SSHHostkeyType.ed25519,
      SSHHostkeyType.rsaSha512,
      SSHHostkeyType.rsaSha256,
      SSHHostkeyType.ecdsa521,
      SSHHostkeyType.ecdsa384,
      SSHHostkeyType.ecdsa256,
    ];

    /// A transport shown [hostKey] by a played server, with [trust]: how it
    /// ended, what each handler was given, and the kinds of host key it
    /// offered.
    Future<
        ({
          Object? endedWith,
          List<(String, Uint8List)> askedPlain,
          List<(String, Uint8List, SSHHostCertificateCheck)> askedCert,
          int ready,
          List<String> offered,
        })> shown(
      PlayedHostKey hostKey, {
      SSHHostCertificateTrust? trust,
      bool certificateHandler = true,
      List<SSHHostkeyType> plain = plainKinds,
    }) async {
      final server = PlayedServer(hostKey: hostKey);
      final askedPlain = <(String, Uint8List)>[];
      final askedCert = <(String, Uint8List, SSHHostCertificateCheck)>[];
      var ready = 0;
      final transport = SSHTransport(
        server.socket,
        algorithms: SSHAlgorithms(
          kex: const [SSHKexType.x25519],
          hostkey: plain,
          cipher: const [SSHCipherType.aes256ctr],
          mac: const [SSHMacType.hmacSha256],
        ),
        hostCertificates: trust,
        onVerifyHostKey: (type, key) {
          askedPlain.add((type, key));
          return true;
        },
        onVerifyHostCertificate: certificateHandler
            ? (type, key, check) {
                askedCert.add((type, key, check));
                return true;
              }
            : null,
        onReady: () => ready++,
      );
      addTearDown(transport.close);
      Object? endedWith;
      final ended = transport.done.then((_) {}, onError: (Object e) {
        endedWith = e;
      });
      final exchanged = server.exchangeKeys().then((_) => true, onError: (Object _) => false);
      if (await Future.any([exchanged, ended.then((_) => false)])) {
        await server.settle();
      } else {
        await ended.timeout(PlayedServer.patience);
      }
      return (
        endedWith: endedWith,
        askedPlain: askedPlain,
        askedCert: askedCert,
        ready: ready,
        offered: server.clientProposals.first.serverHostKeyAlgorithms,
      );
    }

    PlayedHostKey certified(String certificate, SSHKeyPair key, String algorithm) =>
        PlayedHostKey(algorithm, cert(certificate), (hash) => key.sign(hash).encode());

    test('with no authority trusted nothing is offered but the plain kinds, as before', () async {
      final outcome = await shown(PlayedHostKey.of(hostEd25519, algorithm: 'ssh-ed25519'));
      expect(outcome.offered, plainKinds.map((k) => k.name).toList());
      expect(outcome.askedPlain, hasLength(1));
      expect(outcome.askedCert, isEmpty);
      // The same where a trust is given with nothing in it.
      final empty = await shown(PlayedHostKey.of(hostEd25519, algorithm: 'ssh-ed25519'),
          trust: SSHHostCertificateTrust(authorities: const [], hostName: name));
      expect(empty.offered, plainKinds.map((k) => k.name).toList());
    });

    test('with one, the certificate kinds come first, in the order of the plain ones', () async {
      final outcome = await shown(PlayedHostKey.of(hostEd25519, algorithm: 'ssh-ed25519'), trust: trust());
      expect(outcome.offered, [
        'ssh-ed25519-cert-v01@openssh.com',
        'rsa-sha2-512-cert-v01@openssh.com',
        'rsa-sha2-256-cert-v01@openssh.com',
        'ecdsa-sha2-nistp521-cert-v01@openssh.com',
        'ecdsa-sha2-nistp384-cert-v01@openssh.com',
        'ecdsa-sha2-nistp256-cert-v01@openssh.com',
        ...plainKinds.map((k) => k.name),
      ]);
      // A host with no certificate is connected to by its plain key.
      expect(outcome.endedWith, isNull);
      expect(outcome.askedPlain.single.$1, 'ssh-ed25519');
    });

    test('ssh-rsa-cert-v01 (the exchange signed with SHA-1) only where plain ssh-rsa is offered', () async {
      final withSha1 = await shown(PlayedHostKey.of(hostEd25519, algorithm: 'ssh-ed25519'),
          trust: trust(), plain: const [SSHHostkeyType.ed25519, SSHHostkeyType.rsaSha1]);
      expect(withSha1.offered,
          ['ssh-ed25519-cert-v01@openssh.com', 'ssh-rsa-cert-v01@openssh.com', 'ssh-ed25519', 'ssh-rsa']);
    });

    for (final (certificate, key, algorithm, plainType) in [
      ('ed25519', hostEd25519, 'ssh-ed25519-cert-v01@openssh.com', 'ssh-ed25519'),
      ('rsa', hostRsa.signingAsRsa(SSHRsaSignatureType.sha512), 'rsa-sha2-512-cert-v01@openssh.com', 'rsa-sha2-512'),
      ('rsa', hostRsa, 'rsa-sha2-256-cert-v01@openssh.com', 'rsa-sha2-256'),
      ('p256', hostEcdsa['256']!, 'ecdsa-sha2-nistp256-cert-v01@openssh.com', 'ecdsa-sha2-nistp256'),
      ('p384', hostEcdsa['384']!, 'ecdsa-sha2-nistp384-cert-v01@openssh.com', 'ecdsa-sha2-nistp384'),
      ('p521', hostEcdsa['521']!, 'ecdsa-sha2-nistp521-cert-v01@openssh.com', 'ecdsa-sha2-nistp521'),
    ]) {
      test('a good $algorithm certificate is handed over with the plain key, accepted', () async {
        final outcome = await shown(certified(certificate, key, algorithm), trust: trust());
        expect(outcome.endedWith, isNull);
        expect(outcome.ready, 1);
        expect(outcome.askedPlain, isEmpty);
        final (type, blob, check) = outcome.askedCert.single;
        expect(type, plainType);
        expect(blob, key.toPublicKey().encode());
        expect(check.accepted, isTrue);
        expect(check.certificate.principals, contains(name));
      });
    }

    test('a certificate whose key did not sign the exchange ends the connection, asking nobody', () async {
      // The certificate of the Ed25519 host key, and the exchange signed by
      // another Ed25519 key.
      final outcome = await shown(
        PlayedHostKey('ssh-ed25519-cert-v01@openssh.com', cert('ed25519'),
            (hash) => PlayedHostKey.ed25519().sign(hash)),
        trust: trust(),
      );
      expect(outcome.endedWith,
          isA<SSHHostkeyError>().having((e) => e.fault, 'fault', SSHHostkeyFault.notSigned));
      expect(outcome.askedCert, isEmpty);
      expect(outcome.askedPlain, isEmpty);
      expect(outcome.ready, 0);
    });

    test('an RSA certificate agreed on with SHA-512 and signed with SHA-256 is refused', () async {
      final outcome = await shown(certified('rsa', hostRsa, 'rsa-sha2-512-cert-v01@openssh.com'), trust: trust());
      expect(outcome.endedWith, isA<SSHHostkeyError>());
      expect(outcome.askedCert, isEmpty);
    });

    test('a plain key shown under a certificate kind is refused', () async {
      final outcome = await shown(
        PlayedHostKey('ssh-ed25519-cert-v01@openssh.com', hostEd25519.toPublicKey().encode(),
            (hash) => hostEd25519.sign(hash).encode()),
        trust: trust(),
      );
      expect(outcome.endedWith, isA<SSHHostkeyError>());
      expect(outcome.askedCert, isEmpty);
    });

    test('a certificate of another kind than was agreed on is refused', () async {
      final outcome = await shown(certified('p256', hostEcdsa['256']!, 'ssh-ed25519-cert-v01@openssh.com'),
          trust: trust());
      expect(outcome.endedWith, isA<SSHHostkeyError>());
      expect(outcome.askedCert, isEmpty);
    });

    for (final (certificate, problem) in [
      ('other_ca', SSHHostCertificateProblem.unknownAuthority),
      ('expired', SSHHostCertificateProblem.expired),
      ('not_yet', SSHHostCertificateProblem.notYetValid),
      ('wrong_principal', SSHHostCertificateProblem.wrongPrincipal),
      ('user_cert', SSHHostCertificateProblem.notHostCertificate),
      ('critical', SSHHostCertificateProblem.criticalOption),
      ('no_principals', SSHHostCertificateProblem.noPrincipals),
    ]) {
      test('$certificate: handed over with the plain key and why it does not count', () async {
        final outcome = await shown(
            certified(certificate, hostEd25519, 'ssh-ed25519-cert-v01@openssh.com'), trust: trust());
        expect(outcome.endedWith, isNull, reason: 'whoever verifies decides by the plain key then');
        final (type, blob, check) = outcome.askedCert.single;
        expect(type, 'ssh-ed25519');
        expect(blob, hostEd25519.toPublicKey().encode());
        expect(check.accepted, isFalse);
        expect(check.problem, problem);
      });
    }

    test('signed with SHA-1 by an RSA authority: not accepted', () async {
      final outcome = await shown(certified('by_rsa_sha1', hostEd25519, 'ssh-ed25519-cert-v01@openssh.com'),
          trust: trust(authorities: ['ca_rsa']));
      expect(outcome.askedCert.single.$3.problem, SSHHostCertificateProblem.weakSignature);
    });

    test('with no certificate handler the plain key alone goes to onVerifyHostKey', () async {
      final outcome = await shown(certified('ed25519', hostEd25519, 'ssh-ed25519-cert-v01@openssh.com'),
          trust: trust(), certificateHandler: false);
      expect(outcome.askedPlain.single.$1, 'ssh-ed25519');
      expect(outcome.askedPlain.single.$2, hostEd25519.toPublicKey().encode());
    });

    test('the certificate is the key a re-key is held to', () async {
      final server = PlayedServer(hostKey: certified('ed25519', hostEd25519, 'ssh-ed25519-cert-v01@openssh.com'));
      final transport = SSHTransport(
        server.socket,
        algorithms: const SSHAlgorithms(
          kex: [SSHKexType.x25519],
          hostkey: [SSHHostkeyType.ed25519],
          cipher: [SSHCipherType.aes256ctr],
          mac: [SSHMacType.hmacSha256],
        ),
        hostCertificates: trust(),
        onVerifyHostCertificate: (type, key, check) => check.accepted,
      );
      addTearDown(transport.close);
      Object? endedWith;
      unawaited(transport.done.then((_) {}, onError: (Object e) => endedWith = e));
      await server.exchangeKeys();
      await server.settle();
      expect(transport.verifiedHostKey, cert('ed25519'));
      // The same host key with another certificate (a renewed one) is
      // another key shown to an open connection.
      await server
          .rekey(hostKey: certified('extension', hostEd25519, 'ssh-ed25519-cert-v01@openssh.com'))
          .catchError((Object _) {});
      await server.settle();
      expect(endedWith, isA<SSHHostkeyError>().having((e) => e.fault, 'fault', SSHHostkeyFault.changed));
    });
  });
}

int _find(List<int> haystack, List<int> needle) {
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    var all = true;
    for (var j = 0; j < needle.length; j++) {
      if (haystack[i + j] != needle[j]) {
        all = false;
        break;
      }
    }
    if (all) return i;
  }
  throw StateError('not found');
}
