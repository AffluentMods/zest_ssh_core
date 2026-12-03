// SPDX-License-Identifier: MIT
import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/digests/sha256.dart';
import 'package:zest_ssh_core/src/hostkey/hostkey_ecdsa.dart';
import 'package:zest_ssh_core/src/hostkey/hostkey_ed25519.dart';
import 'package:zest_ssh_core/src/hostkey/hostkey_rsa.dart';
import 'package:zest_ssh_core/src/ssh_message.dart';
import 'package:zest_ssh_core/src/utils/bigint.dart';

/// An OpenSSH certificate as a server shows it in place of its host key
/// (PROTOCOL.certkeys in the OpenSSH source): the host's public key, and
/// what a certificate authority signed about it.
///
/// [parse] reads it, and refuses what is not a certificate of a kind this
/// library knows, or does not read to its end; it checks nothing of what
/// the certificate says. [check] does, against the authorities whoever
/// connects trusts ([SSHHostCertificateTrust]).
class SSHHostCertificate {
  SSHHostCertificate._({
    required this.type,
    required this.keyType,
    required this.publicKey,
    required this.serial,
    required this.certificateType,
    required this.keyIdBytes,
    required this.principalBytes,
    required this.validAfter,
    required this.validBefore,
    required this.criticalOptions,
    required this.extensions,
    required this.authorityKey,
    required this.signature,
    required this.signed,
  });

  /// The certificate's own type name, its first field
  /// (`ssh-ed25519-cert-v01@openssh.com`).
  final String type;

  /// The type of the key it certifies (`ssh-ed25519`, `ssh-rsa`,
  /// `ecdsa-sha2-nistp256`).
  final String keyType;

  /// The key it certifies, encoded as a plain public key of [keyType]: the
  /// host's key. A host that shows a certificate shows this key in it, so a
  /// pin of its fingerprint matches whether or not a certificate comes with
  /// it.
  final Uint8List publicKey;

  /// The serial number the authority gave it (an unsigned 64-bit number).
  final BigInt serial;

  /// 1 for a certificate of a user, 2 for one of a host
  /// ([kHostCertificateType]).
  final int certificateType;

  /// The key id, as the authority wrote it.
  final Uint8List keyIdBytes;

  /// The principals, as the authority wrote them: for a host, the names and
  /// addresses it may be reached by.
  final List<Uint8List> principalBytes;

  /// Seconds since the epoch, unsigned 64-bit: the certificate counts from
  /// [validAfter] up to (not including) [validBefore]. The highest value
  /// for [validBefore] means it does not end.
  final BigInt validAfter;
  final BigInt validBefore;

  /// The critical options, names and data, in their order. A host
  /// certificate has none defined: whatever is here makes it not count.
  final List<(String, Uint8List)> criticalOptions;

  /// The extensions, names and data. None is defined for a host
  /// certificate, and an unknown one is passed over, as the format says.
  final List<(String, Uint8List)> extensions;

  /// The authority's public key, as a plain public key.
  final Uint8List authorityKey;

  /// The authority's signature over [signed].
  final Uint8List signature;

  /// Everything of the certificate that comes before its signature: what
  /// the authority signed.
  final Uint8List signed;

  /// The type number of a host certificate.
  static const kHostCertificateType = 2;

  /// The highest value a time in a certificate can have: "forever".
  static final BigInt kForever = (BigInt.one << 64) - BigInt.one;

  /// The key id, as text (what is no UTF-8 shown as a replacement mark).
  String get keyId => utf8.decode(keyIdBytes, allowMalformed: true);

  /// The principals, as text (what is no UTF-8 shown as a replacement mark).
  List<String> get principals => [for (final p in principalBytes) utf8.decode(p, allowMalformed: true)];

  /// When it starts to count.
  DateTime get validFrom => _time(validAfter)!;

  /// When it stops counting; null where it does not.
  DateTime? get validUntil => validBefore == kForever ? null : _time(validBefore);

  /// The SHA-256 fingerprint of the authority's key, as `ssh-keygen -l`
  /// prints it (`SHA256:` and the hash in base64 without padding).
  String get authorityFingerprint => sha256Fingerprint(authorityKey);

  /// [seconds] since the epoch as a time in UTC, held to what a [DateTime]
  /// holds.
  static DateTime? _time(BigInt seconds) {
    // A DateTime holds up to 8.64e15 milliseconds either side of the epoch.
    final most = BigInt.from(8640000000000);
    final s = seconds > most ? most : seconds;
    return DateTime.fromMillisecondsSinceEpoch(s.toInt() * 1000, isUtc: true);
  }

  /// The SHA-256 fingerprint of the public key [blob], as `ssh-keygen -l`
  /// prints it.
  static String sha256Fingerprint(Uint8List blob) =>
      'SHA256:${base64.encode(SHA256Digest().process(blob)).replaceAll('=', '')}';

  /// The certificate types this library reads, and the type of the key each
  /// certifies.
  static const certifiedKeyTypes = {
    'ssh-ed25519-cert-v01@openssh.com': 'ssh-ed25519',
    'ssh-rsa-cert-v01@openssh.com': 'ssh-rsa',
    'ecdsa-sha2-nistp256-cert-v01@openssh.com': 'ecdsa-sha2-nistp256',
    'ecdsa-sha2-nistp384-cert-v01@openssh.com': 'ecdsa-sha2-nistp384',
    'ecdsa-sha2-nistp521-cert-v01@openssh.com': 'ecdsa-sha2-nistp521',
  };

  /// Reads the certificate [blob]. A [FormatException] where it is not a
  /// certificate of a kind in [certifiedKeyTypes], is cut short, or has
  /// anything after its signature.
  static SSHHostCertificate parse(Uint8List blob) {
    final r = _Reader(blob);
    final type = r.text(maxLength: 64);
    final keyType = certifiedKeyTypes[type];
    if (keyType == null) throw FormatException('Not a certificate of a known kind: ${_shown(type)}');
    final nonce = r.string(maxLength: 256);
    if (nonce.length < 16) throw const FormatException('The certificate\'s nonce is shorter than 16 bytes');
    final partsFrom = r.offset;
    switch (keyType) {
      case 'ssh-ed25519':
        r.string(maxLength: 64);
      case 'ssh-rsa':
        r.string(maxLength: 2049); // e
        r.string(maxLength: 2049); // n
      default:
        r.string(maxLength: 32); // the curve
        r.string(maxLength: 256); // the point
    }
    final parts = Uint8List.sublistView(blob, partsFrom, r.offset);
    final publicKey = (SSHMessageWriter()
          ..writeUtf8(keyType)
          ..writeBytes(parts))
        .takeBytes();
    final serial = r.uint64();
    final certificateType = r.uint32();
    final keyId = r.string(maxLength: 4096);
    final principalsReader = _Reader(r.string(maxLength: 65536));
    final principals = <Uint8List>[];
    while (!principalsReader.done) {
      principals.add(principalsReader.string(maxLength: 4096));
      if (principals.length > 1024) throw const FormatException('The certificate names too many principals');
    }
    final validAfter = r.uint64();
    final validBefore = r.uint64();
    final critical = _options(r.string(maxLength: 65536));
    final extensions = _options(r.string(maxLength: 65536));
    r.string(maxLength: 65536); // reserved
    final authorityKey = r.string(maxLength: 16384);
    final signed = Uint8List.sublistView(blob, 0, r.offset);
    final signature = r.string(maxLength: 16384);
    if (!r.done) throw const FormatException('The certificate has bytes after its signature');
    return SSHHostCertificate._(
      type: type,
      keyType: keyType,
      publicKey: publicKey,
      serial: serial,
      certificateType: certificateType,
      keyIdBytes: Uint8List.fromList(keyId),
      principalBytes: List.unmodifiable([for (final p in principals) Uint8List.fromList(p)]),
      validAfter: validAfter,
      validBefore: validBefore,
      criticalOptions: List.unmodifiable(critical),
      extensions: List.unmodifiable(extensions),
      authorityKey: Uint8List.fromList(authorityKey),
      signature: Uint8List.fromList(signature),
      signed: Uint8List.fromList(signed),
    );
  }

  static List<(String, Uint8List)> _options(Uint8List bytes) {
    final r = _Reader(bytes);
    final out = <(String, Uint8List)>[];
    while (!r.done) {
      final name = utf8.decode(r.string(maxLength: 1024), allowMalformed: true);
      final data = r.string(maxLength: 65536);
      out.add((name, Uint8List.fromList(data)));
      if (out.length > 1024) throw const FormatException('The certificate has too many options');
    }
    return out;
  }

  static String _shown(String text) {
    final cut = text.length > 64 ? '${text.substring(0, 64)}...' : text;
    return cut.replaceAll(RegExp(r'[^A-Za-z0-9@._+\-]'), '?');
  }

  /// What [trust] makes of this certificate, at the time its clock says.
  ///
  /// It counts ([SSHHostCertificateCheck.accepted]) only where all of these
  /// hold, checked in this order, the first that fails being the problem:
  /// - its authority's key is none that was removed
  ///   ([SSHHostCertificateProblem.removedAuthority]), and is one of those
  ///   trusted, byte for byte ([SSHHostCertificateProblem.unknownAuthority]);
  /// - the authority's signature over it is good, with a kind of signature
  ///   that is taken: none with SHA-1 ([SSHHostCertificateProblem.weakSignature],
  ///   [SSHHostCertificateProblem.badSignature],
  ///   [SSHHostCertificateProblem.unsupportedAuthority]);
  /// - it is a host certificate ([SSHHostCertificateProblem.notHostCertificate]);
  /// - it counts now, with [SSHHostCertificateTrust.clockSkew] either way
  ///   ([SSHHostCertificateProblem.notYetValid], [SSHHostCertificateProblem.expired]);
  /// - it names principals, and the host's name among them exactly
  ///   ([SSHHostCertificateProblem.noPrincipals],
  ///   [SSHHostCertificateProblem.wrongPrincipal]);
  /// - it has no critical option ([SSHHostCertificateProblem.criticalOption]).
  ///
  /// That the host holds the certified key is not checked here: the
  /// transport checks the host's signature of the exchange with it, and
  /// refuses the connection where it is not, before this is asked.
  SSHHostCertificateCheck check(SSHHostCertificateTrust trust) {
    SSHHostCertificateCheck problem(SSHHostCertificateProblem p, [String? detail]) =>
        SSHHostCertificateCheck._(this, p, detail);

    if (trust.removed.any((k) => _sameBytes(k, authorityKey))) {
      return problem(SSHHostCertificateProblem.removedAuthority);
    }
    if (!trust.authorities.any((k) => _sameBytes(k, authorityKey))) {
      return problem(SSHHostCertificateProblem.unknownAuthority);
    }
    final signedProblem = authoritySigned();
    if (signedProblem != null) return problem(signedProblem);
    if (certificateType != kHostCertificateType) {
      return problem(SSHHostCertificateProblem.notHostCertificate, '$certificateType');
    }
    final now = BigInt.from(trust.now().toUtc().millisecondsSinceEpoch ~/ 1000);
    final skew = BigInt.from(trust.clockSkew.inSeconds);
    if (now + skew < validAfter) return problem(SSHHostCertificateProblem.notYetValid);
    if (validBefore != kForever && now - skew >= validBefore) return problem(SSHHostCertificateProblem.expired);
    if (principalBytes.isEmpty) return problem(SSHHostCertificateProblem.noPrincipals);
    final wanted = utf8.encode(trust.hostName);
    if (!principalBytes.any((p) => _sameBytes(p, wanted))) {
      return problem(SSHHostCertificateProblem.wrongPrincipal, trust.hostName);
    }
    if (criticalOptions.isNotEmpty) {
      return problem(SSHHostCertificateProblem.criticalOption, criticalOptions.map((o) => _shown(o.$1)).join(','));
    }
    return SSHHostCertificateCheck._(this, null, null);
  }

  /// Whether [authorityKey] signed this certificate: null where it did, with
  /// a kind of signature that is taken; the problem where not.
  SSHHostCertificateProblem? authoritySigned() {
    final String caType;
    final String sigType;
    try {
      caType = _Reader(authorityKey).text(maxLength: 64);
    } on FormatException {
      return SSHHostCertificateProblem.unsupportedAuthority;
    }
    try {
      sigType = _Reader(signature).text(maxLength: 64);
    } on FormatException {
      return SSHHostCertificateProblem.badSignature;
    }
    try {
      switch (caType) {
        case 'ssh-ed25519':
          if (sigType != 'ssh-ed25519') return SSHHostCertificateProblem.badSignature;
          final sig = _signatureBytes(signature);
          if (sig.length != 64) return SSHHostCertificateProblem.badSignature;
          final key = SSHEd25519PublicKey.decode(authorityKey);
          return key.verify(signed, SSHEd25519Signature(sig)) ? null : SSHHostCertificateProblem.badSignature;
        case 'ssh-rsa':
          // An authority's signature with SHA-1 is refused, as OpenSSH 8.2
          // and later refuse it (CASignatureAlgorithms): SHA-1 no longer
          // holds against a signature forged by a chosen prefix.
          if (sigType == SSHRsaSignatureType.sha1) return SSHHostCertificateProblem.weakSignature;
          if (sigType != SSHRsaSignatureType.sha256 && sigType != SSHRsaSignatureType.sha512) {
            return SSHHostCertificateProblem.badSignature;
          }
          final key = SSHRsaPublicKey.decode(authorityKey);
          if (!_rsaKeyTaken(key)) return SSHHostCertificateProblem.unsupportedAuthority;
          // The library's own check of an RSA signature, with its own
          // arithmetic (hostkey_rsa.dart): never BigInt.modPow.
          return key.verify(signed, SSHRsaSignature(sigType, _signatureBytes(signature)))
              ? null
              : SSHHostCertificateProblem.badSignature;
        case 'ecdsa-sha2-nistp256':
        case 'ecdsa-sha2-nistp384':
        case 'ecdsa-sha2-nistp521':
          if (sigType != caType) return SSHHostCertificateProblem.badSignature;
          final key = SSHEcdsaPublicKey.decode(authorityKey);
          final inner = _Reader(_signatureBytes(signature));
          final r = decodeBigIntWithSign(1, inner.string(maxLength: 80));
          final s = decodeBigIntWithSign(1, inner.string(maxLength: 80));
          if (!inner.done) return SSHHostCertificateProblem.badSignature;
          return key.verify(signed, SSHEcdsaSignature(sigType, r, s)) ? null : SSHHostCertificateProblem.badSignature;
        default:
          return SSHHostCertificateProblem.unsupportedAuthority;
      }
    } catch (_) {
      // Whatever did not read, of the key or of the signature, is no
      // signature of the authority.
      return SSHHostCertificateProblem.badSignature;
    }
  }

  /// The bytes of a signature blob (type, then the signature as one string),
  /// with nothing after them.
  static Uint8List _signatureBytes(Uint8List blob) {
    final r = _Reader(blob);
    r.text(maxLength: 64);
    final bytes = r.string(maxLength: 16384);
    if (!r.done) throw const FormatException('The signature has bytes after it');
    return bytes;
  }

  /// Whether an authority's RSA key is one that is taken: an odd modulus of
  /// 2048 to 16384 bits, and an odd public exponent of at least 3 and no
  /// more than 64 bits.
  static bool _rsaKeyTaken(SSHRsaPublicKey key) =>
      key.n.isOdd &&
      key.n.bitLength >= 2048 &&
      key.n.bitLength <= 16384 &&
      key.e.isOdd &&
      key.e >= BigInt.from(3) &&
      key.e.bitLength <= 64;

  /// Whether [key] (a plain public key) is of a kind this library takes as
  /// a certificate authority's: Ed25519, ECDSA on the three NIST curves, or
  /// RSA of 2048 to 16384 bits. Null where it is; why not where not.
  static String? authorityKeyProblem(Uint8List key) {
    try {
      final r = _Reader(key);
      final type = r.text(maxLength: 64);
      switch (type) {
        case 'ssh-ed25519':
          final pk = r.string(maxLength: 64);
          if (pk.length != 32 || !r.done) return 'not an Ed25519 key';
          return null;
        case 'ssh-rsa':
          r.string(maxLength: 2049);
          r.string(maxLength: 2049);
          if (!r.done) return 'not an RSA key';
          return _rsaKeyTaken(SSHRsaPublicKey.decode(key)) ? null : 'an RSA key of 2048 to 16384 bits is taken';
        case 'ecdsa-sha2-nistp256':
        case 'ecdsa-sha2-nistp384':
        case 'ecdsa-sha2-nistp521':
          r.string(maxLength: 32);
          r.string(maxLength: 256);
          if (!r.done) return 'not an ECDSA key';
          SSHEcdsaPublicKey.decode(key);
          return null;
        default:
          return 'a key of the type ${_shown(type)} is not taken as an authority';
      }
    } catch (_) {
      return 'not a public key';
    }
  }

  static bool _sameBytes(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }
}

/// Why a host certificate does not count ([SSHHostCertificate.check]).
enum SSHHostCertificateProblem {
  /// Signed by an authority that was trusted for the host and then removed.
  removedAuthority,

  /// Signed by an authority that is not trusted for the host.
  unknownAuthority,

  /// The authority's key is of a kind that is not taken.
  unsupportedAuthority,

  /// The authority's signature over it is not good.
  badSignature,

  /// The authority signed it with SHA-1 (`ssh-rsa`), which is not taken.
  weakSignature,

  /// It is a user's certificate, not a host's.
  notHostCertificate,

  /// It does not count yet.
  notYetValid,

  /// It no longer counts.
  expired,

  /// It names no principal: it would be for any host.
  noPrincipals,

  /// The host's name is not among its principals.
  wrongPrincipal,

  /// It has a critical option, and a host certificate has none defined.
  criticalOption,
}

/// What a host certificate came to ([SSHHostCertificate.check]): the
/// certificate, and why it does not count where it does not.
class SSHHostCertificateCheck {
  SSHHostCertificateCheck._(this.certificate, this.problem, this.detail);

  final SSHHostCertificate certificate;

  /// Why it does not count; null where it does.
  final SSHHostCertificateProblem? problem;

  /// What goes with [problem], for a person to read: the critical options'
  /// names, the certificate type number, the name that was looked for.
  final String? detail;

  /// Whether the certificate counts: a trusted authority signed it for this
  /// host, as a host certificate, and it counts now.
  bool get accepted => problem == null;

  @override
  String toString() => 'SSHHostCertificateCheck(${problem?.name ?? 'accepted'}'
      '${detail == null ? '' : ': $detail'}, ca ${certificate.authorityFingerprint}, '
      'serial ${certificate.serial}, id "${SSHHostCertificate._shown(certificate.keyId)}")';
}

/// The certificate authorities whoever connects trusts for one host, and the
/// name the host was reached by: given to a client, it offers host
/// certificates ahead of plain host keys, and a certificate the host shows is
/// checked against it ([SSHHostCertificate.check]).
///
/// Where both lists are empty nothing changes: no certificate is offered,
/// and a host is connected to exactly as with no trust at all.
class SSHHostCertificateTrust {
  SSHHostCertificateTrust({
    required List<Uint8List> authorities,
    List<Uint8List> removed = const [],
    required this.hostName,
    this.clockSkew = defaultClockSkew,
    DateTime Function()? clock,
  })  : authorities = List.unmodifiable(authorities),
        removed = List.unmodifiable(removed),
        now = clock ?? DateTime.now;

  /// The public keys (plain, encoded) of the authorities trusted for the
  /// host.
  final List<Uint8List> authorities;

  /// The public keys of authorities that were trusted for the host and were
  /// removed: a certificate one of them signed does not count, and says so.
  final List<Uint8List> removed;

  /// The name or address the host was reached by, as a principal of its
  /// certificate has to name it, exactly (OpenSSH matches a host
  /// certificate's principals with no patterns).
  final String hostName;

  /// How far the two clocks may be apart: a certificate counts from this
  /// long before its start to this long after its end.
  final Duration clockSkew;

  /// Five minutes.
  static const defaultClockSkew = Duration(minutes: 5);

  /// The time a certificate is checked at.
  final DateTime Function() now;

  /// Whether host certificates are offered.
  bool get offersCertificates => authorities.isNotEmpty || removed.isNotEmpty;
}

/// A bounds-checked reader of the SSH wire format.
class _Reader {
  _Reader(this.data);

  final Uint8List data;
  int offset = 0;

  bool get done => offset == data.length;

  Uint8List _take(int n) {
    if (n < 0 || n > data.length - offset) throw const FormatException('Cut short');
    final out = Uint8List.sublistView(data, offset, offset + n);
    offset += n;
    return out;
  }

  int uint32() {
    final b = _take(4);
    return (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
  }

  BigInt uint64() {
    var v = BigInt.zero;
    for (final b in _take(8)) {
      v = (v << 8) | BigInt.from(b);
    }
    return v;
  }

  Uint8List string({required int maxLength}) {
    final n = uint32();
    if (n > maxLength) throw const FormatException('Longer than it may be');
    return _take(n);
  }

  String text({required int maxLength}) => utf8.decode(string(maxLength: maxLength));
}
