// SPDX-License-Identifier: MIT
import 'package:zest_ssh_core/src/ssh_algorithm.dart';

class SSHHostkeyType extends SSHAlgorithm {
  static const rsaSha1 = SSHHostkeyType._('ssh-rsa');
  static const rsaSha256 = SSHHostkeyType._('rsa-sha2-256');
  static const rsaSha512 = SSHHostkeyType._('rsa-sha2-512');
  static const ecdsa256 = SSHHostkeyType._('ecdsa-sha2-nistp256');
  static const ecdsa384 = SSHHostkeyType._('ecdsa-sha2-nistp384');
  static const ecdsa521 = SSHHostkeyType._('ecdsa-sha2-nistp521');
  static const ed25519 = SSHHostkeyType._('ssh-ed25519');
  static const ed448 = SSHHostkeyType._('ssh-ed448');

  // OpenSSH host certificates (PROTOCOL.certkeys): the server shows a
  // certificate a certificate authority signed over its host key, and signs
  // the exchange with that key. They are offered only where whoever connects
  // trusts an authority for the host (SSHHostCertificateTrust), ahead of the
  // plain kinds and in their order; never by themselves.

  static const ed25519Cert = SSHHostkeyType._('ssh-ed25519-cert-v01@openssh.com');

  /// An RSA host certificate whose key signs the exchange with SHA-512. The
  /// certificate itself is an `ssh-rsa-cert-v01@openssh.com` one, as for the
  /// two below: the name says only how the exchange is signed.
  static const rsaSha512Cert = SSHHostkeyType._('rsa-sha2-512-cert-v01@openssh.com');
  static const rsaSha256Cert = SSHHostkeyType._('rsa-sha2-256-cert-v01@openssh.com');

  /// An RSA host certificate whose key signs the exchange with SHA-1. Offered
  /// only where the plain [rsaSha1] is (a compatibility setting).
  static const rsaSha1Cert = SSHHostkeyType._('ssh-rsa-cert-v01@openssh.com');
  static const ecdsa256Cert = SSHHostkeyType._('ecdsa-sha2-nistp256-cert-v01@openssh.com');
  static const ecdsa384Cert = SSHHostkeyType._('ecdsa-sha2-nistp384-cert-v01@openssh.com');
  static const ecdsa521Cert = SSHHostkeyType._('ecdsa-sha2-nistp521-cert-v01@openssh.com');

  const SSHHostkeyType._(this.name);

  /// The name of the algorithm. For example, `"ssh-rsa`"`.
  @override
  final String name;

  /// Whether this is a host certificate kind.
  bool get isCertificate => plainKind != null;

  /// For a host certificate kind, the plain kind of the key it certifies and
  /// that signs the exchange (`rsa-sha2-512` for [rsaSha512Cert]); null for a
  /// plain kind.
  SSHHostkeyType? get plainKind => _plainOf[name];

  /// For a plain kind, the host certificate kind that carries a key of it;
  /// null where there is none ([ed448]) and for a certificate kind.
  SSHHostkeyType? get certificateKind {
    for (final e in _plainOf.entries) {
      if (e.value.name == name) return _certificates[e.key];
    }
    return null;
  }

  /// The type name the certificate itself carries, its first field: an RSA
  /// certificate is `ssh-rsa-cert-v01@openssh.com` whatever hash signs the
  /// exchange. Null for a plain kind.
  String? get certificateBlobType => switch (this) {
        rsaSha512Cert || rsaSha256Cert || rsaSha1Cert => rsaSha1Cert.name,
        _ => isCertificate ? name : null,
      };

  static const _plainOf = {
    'ssh-ed25519-cert-v01@openssh.com': ed25519,
    'rsa-sha2-512-cert-v01@openssh.com': rsaSha512,
    'rsa-sha2-256-cert-v01@openssh.com': rsaSha256,
    'ssh-rsa-cert-v01@openssh.com': rsaSha1,
    'ecdsa-sha2-nistp256-cert-v01@openssh.com': ecdsa256,
    'ecdsa-sha2-nistp384-cert-v01@openssh.com': ecdsa384,
    'ecdsa-sha2-nistp521-cert-v01@openssh.com': ecdsa521,
  };

  static const _certificates = {
    'ssh-ed25519-cert-v01@openssh.com': ed25519Cert,
    'rsa-sha2-512-cert-v01@openssh.com': rsaSha512Cert,
    'rsa-sha2-256-cert-v01@openssh.com': rsaSha256Cert,
    'ssh-rsa-cert-v01@openssh.com': rsaSha1Cert,
    'ecdsa-sha2-nistp256-cert-v01@openssh.com': ecdsa256Cert,
    'ecdsa-sha2-nistp384-cert-v01@openssh.com': ecdsa384Cert,
    'ecdsa-sha2-nistp521-cert-v01@openssh.com': ecdsa521Cert,
  };

  /// [plain] with the certificate kind of each of its kinds that has one put
  /// ahead of all of them, in the same order: what is offered where an
  /// authority is trusted for the host. Kinds that are certificates already
  /// are left out of what is put ahead.
  static List<SSHHostkeyType> withCertificatesFirst(List<SSHHostkeyType> plain) => [
        for (final kind in plain)
          if (kind.certificateKind case final cert?) cert,
        ...plain,
      ];

  @override
  String get typeName => 'SSHHostkeyType';
}
