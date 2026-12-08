// SPDX-License-Identifier: MIT
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:convert/convert.dart';
import 'package:zest_ssh_core/dartssh2.dart';
import 'package:zest_ssh_core/src/hostkey/hostkey_ecdsa.dart';
import 'package:zest_ssh_core/src/hostkey/hostkey_ed25519.dart';
import 'package:zest_ssh_core/src/hostkey/hostkey_ed448.dart';
import 'package:zest_ssh_core/src/hostkey/hostkey_rsa.dart';
import 'package:zest_ssh_core/src/ssh_hostkey.dart';
import 'package:zest_ssh_core/src/ssh_message.dart';
import 'package:zest_ssh_core/src/utils/bigint.dart';
import 'package:zest_ssh_core/src/utils/bcrypt.dart';
import 'package:zest_ssh_core/src/utils/cipher_ext.dart';
import 'package:zest_ssh_core/src/utils/list.dart';
import 'package:pinenacl/ed25519.dart' as ed25519;
import 'package:pointycastle/export.dart';
import 'package:sign_dart/sign_dart.dart' as sign_dart;

/// A key pair that presents other public material than the key it signs
/// with, such as an SSH certificate wrapping a private key. The forwarded
/// agent unwraps it, so an RSA sign request gets the hash it asks for
/// (the wrapper itself signs with the inner key's default).
abstract class SSHWrappedKeyPair {
  SSHKeyPair get innerKey;
}

/// A key pair that makes RSA signatures, which come in three kinds (RFC
/// 8332): with SHA-512, with SHA-256, and the first kind, with SHA-1. A
/// server takes some and refuses the others, so whoever signs in with such
/// a key picks the kind for the server at hand
/// ([SSHClient.serverSignatureAlgorithms]).
///
/// An RSA key pair is one. So is what wraps a key pair and signs with it
/// (a certificate, a key that signs somewhere else): it says of itself
/// what the key it wraps says.
abstract class SSHRsaSignatureChoice implements SSHKeyPair {
  /// The kinds of RSA signature this key can make
  /// ([SSHRsaSignatureType]). Empty where it makes none: what wraps a key
  /// of another kind.
  List<String> get rsaSignatureTypes;

  /// This key, making RSA signatures of the kind [type], which is one of
  /// [rsaSignatureTypes]: its [SSHKeyPair.type] names that kind then.
  SSHKeyPair signingAsRsa(String type);
}

abstract class SSHKeyPair {
  static List<SSHKeyPair> fromPem(String pemText, [String? passphrase]) {
    final pem = SSHPem.decode(pemText);
    switch (pem.type) {
      case 'OPENSSH PRIVATE KEY':
        final pairs = OpenSSHKeyPairs.decode(pem.content);
        return pairs.getPrivateKeys(passphrase);
      case 'RSA PRIVATE KEY':
        final pair = RsaKeyPair.decode(pem);
        return [pair.getPrivateKeys(passphrase)];
      case 'EC PRIVATE KEY':
        final pair = EcKeyPair.decode(pem);
        return [pair.getPrivateKeys(passphrase)];
      case 'PRIVATE KEY':
        final pair = Pkcs8KeyPair.decode(pem.content);
        return [pair.getPrivateKey()];
      default:
        throw UnsupportedError('Unsupported key type: ${pem.type}');
    }
  }

  static bool isEncryptedPem(String pemText) {
    final pem = SSHPem.decode(pemText);
    switch (pem.type) {
      case 'OPENSSH PRIVATE KEY':
        final pairs = OpenSSHKeyPairs.decode(pem.content);
        return pairs.isEncrypted;
      case 'RSA PRIVATE KEY':
        final pair = RsaKeyPair.decode(pem);
        return pair.isEncrypted;
      case 'EC PRIVATE KEY':
        final pair = EcKeyPair.decode(pem);
        return pair.isEncrypted;
      case 'PRIVATE KEY':
        Pkcs8KeyPair.decode(pem.content);
        return false;
      default:
        throw UnsupportedError('Unsupported key type: ${pem.type}');
    }
  }

  /// [name] is the name of the algorithm used when saving the key. This only
  /// affects how the key is serialized.
  String get name;

  /// [type] indicates not only the encoding of the key, but also the the
  /// algorithm used when signing. Until now only RSA keys have [type]s that are
  /// different from [name].
  String get type;

  SSHHostKey toPublicKey();

  /// Synchronous signature path. Software keys (RSA / ECDSA / Ed25519
  /// loaded from PEM) sign in-process with no IO and override this.
  ///
  /// Hardware-token / agent-backed keys live in a different process or
  /// device and require a network round-trip. They override
  /// [signAsync] instead and throw [UnsupportedError] from this
  /// method, since the userauth path always awaits [signAsync].
  SSHSignature sign(Uint8List data);

  /// Async signature path. Default implementation defers to [sign] so
  /// existing software-key implementations stay correct without
  /// changes. Hardware-token / agent implementations override this
  /// to do socket / device IO.
  Future<SSHSignature> signAsync(Uint8List data) async {
    return sign(data);
  }

  String toPem();
}

class OpenSSHKeyPairs {
  static const magic = 'openssh-key-v1';

  /// Name of the algorithm used to encrypt the private key. 'none' means no
  /// encryption.
  final String cipherName;

  /// Key derivation function used to derive the encryption key. 'none' means
  /// no key derivation thus no encryption.
  final String kdfName;

  /// Options for the key derivation function.
  final OpenSSHKdfOptions? kdfOptions;

  /// List of public keys.
  final List<Uint8List> publicKeys;

  /// List of private keys.
  final Uint8List privateKeyBlob;

  /// Whether the private key is encrypted.
  bool get isEncrypted => cipherName != 'none';

  OpenSSHKeyPairs({
    required this.cipherName,
    required this.kdfName,
    required this.kdfOptions,
    required this.publicKeys,
    required this.privateKeyBlob,
  });

  OpenSSHKeyPairs.unencrypted({
    required this.publicKeys,
    required this.privateKeyBlob,
  })  : cipherName = 'none',
        kdfName = 'none',
        kdfOptions = null;

  factory OpenSSHKeyPairs.decode(Uint8List keyBlob) {
    final reader = SSHMessageReader(keyBlob);
    final actualMagic = reader.readBytes(magic.length);
    if (!actualMagic.equals(magic.codeUnits)) {
      throw FormatException('Invalid magic: ${latin1.decode(actualMagic)}');
    }
    reader.readUint8(); // terminator of magic
    final cipher = reader.readUtf8();
    final kdfName = reader.readUtf8();

    late final OpenSSHBcryptKdfOptions? kdfOptions;
    final kdfOptionsBlock = reader.readString();

    if (cipher == 'none') {
      kdfOptions = null;
    } else if (kdfName == 'bcrypt') {
      kdfOptions = OpenSSHBcryptKdfOptions.decode(kdfOptionsBlock);
    } else {
      throw UnsupportedError('Unsupported key derivation function: $kdfName');
    }

    final keyCount = reader.readUint32();
    final publicKeys = <Uint8List>[];
    for (var i = 0; i < keyCount; i++) {
      publicKeys.add(reader.readString());
    }

    final privateKeysBlob = reader.readString();

    return OpenSSHKeyPairs(
      cipherName: cipher,
      kdfName: kdfName,
      kdfOptions: kdfOptions,
      publicKeys: publicKeys,
      privateKeyBlob: privateKeysBlob,
    );
  }

  List<SSHKeyPair> getPrivateKeys([String? passphrase]) {
    late Uint8List unencryptedKeys;

    if (isEncrypted) {
      if (passphrase == null) {
        throw SSHKeyDecryptError('Private key is encrypted');
      }
      final passphraseBytes = Utf8Encoder().convert(passphrase);
      unencryptedKeys = _decryptPrivateKeyBlob(privateKeyBlob, passphraseBytes);
    } else {
      // A passphrase given for a key that has none is not used, as OpenSSH
      // does: one saved beside a key whose passphrase was since removed (on
      // another device, by sync) must not make the key unreadable.
      unencryptedKeys = privateKeyBlob;
    }

    final reader = SSHMessageReader(unencryptedKeys);
    final checkInt1 = reader.readUint32();
    final checkInt2 = reader.readUint32();
    if (checkInt1 != checkInt2) {
      if (isEncrypted) {
        throw SSHKeyDecryptError('Invalid passphrase');
      } else {
        throw SSHKeyDecodeError('Invalid private key');
      }
    }

    final keypairs = <SSHKeyPair>[];
    for (var i = 0; i < publicKeys.length; i++) {
      final type = reader.readUtf8();
      switch (type) {
        case 'ssh-rsa':
          keypairs.add(OpenSSHRsaKeyPair.readFrom(reader));
          break;
        case 'ssh-ed25519':
          keypairs.add(OpenSSHEd25519KeyPair.readFrom(reader));
          break;
        case 'ssh-ed448':
          keypairs.add(OpenSSHEd448KeyPair.readFrom(reader));
          break;
        case 'ecdsa-sha2-nistp256':
        case 'ecdsa-sha2-nistp384':
        case 'ecdsa-sha2-nistp521':
          keypairs.add(OpenSSHEcdsaKeyPair.readFrom(reader));
          break;
        case OpenSSHSkKeyPair.ed25519Type:
        case OpenSSHSkKeyPair.ecdsaType:
          // A security key's key file: no private key in it (it cannot sign
          // by itself), but everything whoever reaches the key signs with.
          keypairs.add(OpenSSHSkKeyPair.readFrom(type, reader));
          break;
        default:
          throw UnsupportedError('Unsupported key type: $type');
      }
    }

    return keypairs;
  }

  String toPem() {
    final writer = SSHMessageWriter();
    writer.writeBytes(Uint8List.fromList(magic.codeUnits));
    writer.writeUint8(0); // terminator of magic

    writer.writeUtf8(cipherName);
    writer.writeUtf8(kdfName);
    writer.writeString(kdfOptions?.encode() ?? Uint8List(0));

    writer.writeUint32(publicKeys.length);
    for (var i = 0; i < publicKeys.length; i++) {
      writer.writeString(publicKeys[i]);
    }

    writer.writeString(privateKeyBlob);
    return SSHPem('OPENSSH PRIVATE KEY', {}, writer.takeBytes()).encode(70);
  }

  Uint8List _decryptPrivateKeyBlob(Uint8List blob, Uint8List passphrase) {
    final cipher = SSHCipherType.fromName(cipherName);

    if (cipher == null) {
      throw UnsupportedError('Unsupported cipher: $cipherName');
    }

    if (this.kdfOptions is! OpenSSHBcryptKdfOptions) {
      throw UnsupportedError('Unsupported key derivation function: $kdfName');
    }

    final kdfOptions = this.kdfOptions as OpenSSHBcryptKdfOptions;

    final kdfHash = Uint8List(cipher.keySize + cipher.ivSize);

    bcrypt_pbkdf(
      passphrase,
      passphrase.lengthInBytes,
      kdfOptions.salt,
      kdfOptions.salt.lengthInBytes,
      kdfHash,
      kdfHash.lengthInBytes,
      kdfOptions.rounds,
    );

    final key = Uint8List.view(kdfHash.buffer, 0, cipher.keySize);
    final iv = Uint8List.view(kdfHash.buffer, cipher.keySize, cipher.ivSize);
    final decryptCipher = cipher.createCipher(key, iv, forEncryption: false);
    return decryptCipher.processAll(blob);
  }

  @override
  String toString() {
    return 'OpenSSHKeyPairs{cipher: $cipherName, kdf: $kdfName, kdfOptions: $kdfOptions, keys.length: ${publicKeys.length}}';
  }
}

abstract class OpenSSHKdfOptions {
  Uint8List encode();
}

class OpenSSHBcryptKdfOptions implements OpenSSHKdfOptions {
  final Uint8List salt;
  final int rounds;

  OpenSSHBcryptKdfOptions(this.salt, this.rounds);

  factory OpenSSHBcryptKdfOptions.decode(Uint8List data) {
    final reader = SSHMessageReader(data);
    final salt = reader.readString();
    final rounds = reader.readUint32();
    // Bound the attacker-controlled cost parameters. A malicious .pub/.pem
    // (or a hostile agent) can set `rounds` to 2^32-1 and the salt to
    // megabytes; bcrypt_pbkdf is deliberately slow, so decoding such a key
    // spins the CPU (and, historically, the UI isolate) indefinitely.
    // ssh-keygen DEFAULTS to 16 rounds, but `-a N` lets a user pick many more
    // and 100+ is common for hardened keys (`ssh-keygen -a 100`), so the
    // ceiling must sit well above the default. 1000 keeps every real-world key
    // working with ~10x headroom over typical hardened values while still
    // rejecting a DoS-sized value.
    if (rounds <= 0 || rounds > 1000) {
      throw FormatException(
          'OpenSSH key bcrypt rounds out of range: $rounds (expected 1-1000)');
    }
    if (salt.length > 1024) {
      throw FormatException('OpenSSH key bcrypt salt too large: ${salt.length}');
    }
    return OpenSSHBcryptKdfOptions(salt, rounds);
  }

  @override
  Uint8List encode() {
    final writer = SSHMessageWriter();
    writer.writeString(salt);
    writer.writeUint32(rounds);
    return writer.takeBytes();
  }

  @override
  String toString() {
    return 'OpenSSHBcryptKdfOptions{salt: ${latin1.decode(salt)}, rounds: $rounds}';
  }
}

mixin OpenSSHKeyPair implements SSHKeyPair {
  void writeTo(SSHMessageWriter writer);

  /// Software keys (RSA, Ed25519, ECDSA loaded from PEM) sign in-process
  /// with no IO, so the async path just synchronously delegates. Hardware
  /// / agent-backed keys override [signAsync] in their own implementations.
  @override
  Future<SSHSignature> signAsync(Uint8List data) async => sign(data);

  @override
  String toPem() {
    final writer = SSHMessageWriter();
    final checkInt = Random.secure().nextInt(0xFFFFFFFF);

    writer.writeUint32(checkInt);
    writer.writeUint32(checkInt);
    writer.writeUtf8(name);
    writeTo(writer);

    // pad with bytes 1, 2, 3, ...
    for (var i = 0; writer.length % 8 != 0; i++) {
      writer.writeUint8(i + 1);
    }

    return OpenSSHKeyPairs.unencrypted(
      publicKeys: [toPublicKey().encode()],
      privateKeyBlob: writer.takeBytes(),
    ).toPem();
  }
}

class OpenSSHRsaKeyPair with OpenSSHKeyPair implements SSHRsaSignatureChoice {
  @override
  final name = 'ssh-rsa';

  /// The kind of signature this key makes ([SSHRsaSignatureType]): with
  /// SHA-256, unless it was made to sign otherwise ([signingAsRsa]).
  @override
  final String type;

  final BigInt n;
  final BigInt e;

  final BigInt d;
  final BigInt iqmp;
  final BigInt p;
  final BigInt q;

  final String comment;

  OpenSSHRsaKeyPair(
    this.n,
    this.e,
    this.d,
    this.iqmp,
    this.p,
    this.q,
    this.comment, {
    String type = SSHRsaSignatureType.sha256,
  }) : type = SSHRsaSignatureType.known(type);

  @override
  List<String> get rsaSignatureTypes => SSHRsaSignatureType.all;

  @override
  OpenSSHRsaKeyPair signingAsRsa(String type) => OpenSSHRsaKeyPair(n, e, d, iqmp, p, q, comment, type: type);

  factory OpenSSHRsaKeyPair.readFrom(SSHMessageReader reader) {
    final n = reader.readMpint();
    final e = reader.readMpint();
    final d = reader.readMpint();
    final iqmp = reader.readMpint();
    final p = reader.readMpint();
    final q = reader.readMpint();
    final comment = reader.readUtf8();
    return OpenSSHRsaKeyPair(n, e, d, iqmp, p, q, comment);
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHRsaPublicKey(e, n);
  }

  /// Signs [data]; the signature is checked with the key's public half
  /// before it is given out ([signRsaChecked]).
  @override
  SSHRsaSignature sign(Uint8List data) =>
      signRsaChecked(n: n, e: e, d: d, p: p, q: q, data: data, type: type);

  @override
  void writeTo(SSHMessageWriter writer) {
    writer.writeMpint(n);
    writer.writeMpint(e);
    writer.writeMpint(d);
    writer.writeMpint(iqmp);
    writer.writeMpint(p);
    writer.writeMpint(q);
    writer.writeUtf8(comment);
  }

  @override
  String toString() {
    return 'OpenSSHRsaKeyPair(comment: "$comment")';
  }
}

class OpenSSHEd25519KeyPair with OpenSSHKeyPair {
  @override
  final name = 'ssh-ed25519';

  @override
  final type = 'ssh-ed25519';

  final Uint8List publicKey;

  final Uint8List privateKey;

  final String comment;

  OpenSSHEd25519KeyPair(this.publicKey, this.privateKey, this.comment);

  factory OpenSSHEd25519KeyPair.readFrom(SSHMessageReader reader) {
    final publicKey = reader.readString();
    final privateKey = reader.readString();
    final comment = reader.readUtf8();
    return OpenSSHEd25519KeyPair(publicKey, privateKey, comment);
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHEd25519PublicKey(publicKey);
  }

  @override
  SSHEd25519Signature sign(Uint8List data) {
    final signer = ed25519.SigningKey.fromValidBytes(privateKey);
    return SSHEd25519Signature(signer.sign(data).asTypedList.sublist(0, 64));
  }

  @override
  void writeTo(SSHMessageWriter writer) {
    writer.writeString(publicKey);
    writer.writeString(privateKey);
    writer.writeUtf8(comment);
  }

  @override
  String toString() {
    return 'OpenSSHEd25519KeyPair(comment: "$comment")';
  }
}

/// An OpenSSH security key ("sk") key as its key file holds it (OpenSSH's
/// PROTOCOL.u2f): the public key, the application it was made for ("ssh:"
/// unless the person chose another), the flags it was made with and the key
/// handle the security key is asked by.
///
/// The file holds no private key: that never leaves the security key. So
/// this cannot sign, and says so ([SSHKeyOnSecurityKeyError]); whoever has
/// a way to the security key signs with these parts (the system's SSH agent
/// on a computer; the app's own conversation with the key on a phone).
class OpenSSHSkKeyPair with OpenSSHKeyPair {
  static const ed25519Type = 'sk-ssh-ed25519@openssh.com';
  static const ecdsaType = 'sk-ecdsa-sha2-nistp256@openssh.com';

  /// The flags a key is made with (OpenSSH's sk-api.h).
  static const int flagUserPresenceRequired = 0x01;
  static const int flagUserVerificationRequired = 0x04;
  static const int flagResidentKey = 0x20;

  /// Whether [type] is a security key's.
  static bool isSkType(String type) => type == ed25519Type || type == ecdsaType;

  OpenSSHSkKeyPair({
    required this.type,
    required Uint8List publicKey,
    required this.application,
    required this.flags,
    required Uint8List keyHandle,
    Uint8List? reserved,
    this.comment = '',
  })  : publicKey = Uint8List.fromList(publicKey),
        keyHandle = Uint8List.fromList(keyHandle),
        reserved = Uint8List.fromList(reserved ?? const []) {
    if (type == ed25519Type) {
      if (publicKey.length != 32) throw SSHKeyDecodeError('An Ed25519 security key\'s public key is 32 bytes');
    } else if (type == ecdsaType) {
      if (publicKey.length != 65 || publicKey[0] != 0x04) {
        throw SSHKeyDecodeError('A P-256 security key\'s public key is an uncompressed point');
      }
    } else {
      throw SSHKeyDecodeError('Not a security key type: $type');
    }
    if (application.isEmpty) throw SSHKeyDecodeError('A security key\'s key names its application');
    if (keyHandle.isEmpty) throw SSHKeyDecodeError('A security key\'s key has a key handle');
    if (flags < 0 || flags > 0xff) throw SSHKeyDecodeError('A security key\'s flags are one byte');
  }

  /// The key after its type name in a key file's private part.
  factory OpenSSHSkKeyPair.readFrom(String type, SSHMessageReader reader) {
    final Uint8List publicKey;
    if (type == ecdsaType) {
      final curve = reader.readUtf8();
      if (curve != 'nistp256') throw SSHKeyDecodeError('A security key on a curve other than nistp256: $curve');
      publicKey = reader.readString();
    } else {
      publicKey = reader.readString();
    }
    final application = reader.readUtf8();
    final flags = reader.readUint8();
    final keyHandle = reader.readString();
    final reserved = reader.readString();
    final comment = reader.readUtf8();
    return OpenSSHSkKeyPair(
      type: type,
      publicKey: publicKey,
      application: application,
      flags: flags,
      keyHandle: keyHandle,
      reserved: reserved,
      comment: comment,
    );
  }

  @override
  final String type;

  @override
  String get name => type;

  /// Ed25519: the 32 bytes. P-256: the point, uncompressed (04, x, y).
  final Uint8List publicKey;

  final String application;

  final int flags;

  final Uint8List keyHandle;

  final Uint8List reserved;

  final String comment;

  /// Whether the security key waits for a touch before it signs.
  bool get touchRequired => flags & flagUserPresenceRequired != 0;

  /// Whether the security key asks for its PIN or a fingerprint each time.
  bool get verifyRequired => flags & flagUserVerificationRequired != 0;

  @override
  SSHHostKey toPublicKey() => SSHSkPublicKey(type: type, publicKey: publicKey, application: application);

  @override
  SSHSignature sign(Uint8List data) => throw SSHKeyOnSecurityKeyError(type);

  @override
  void writeTo(SSHMessageWriter writer) {
    if (type == ecdsaType) writer.writeUtf8('nistp256');
    writer.writeString(publicKey);
    writer.writeUtf8(application);
    writer.writeUint8(flags);
    writer.writeString(keyHandle);
    writer.writeString(reserved);
    writer.writeUtf8(comment);
  }

  @override
  String toString() => 'OpenSSHSkKeyPair($type, comment: "$comment")';
}

/// The public half of a security key's key, as a server's authorized_keys
/// holds it: the type, (for P-256) the curve, the key, the application.
class SSHSkPublicKey implements SSHHostKey {
  SSHSkPublicKey({required this.type, required this.publicKey, required this.application});

  final String type;
  final Uint8List publicKey;
  final String application;

  @override
  Uint8List encode() {
    final writer = SSHMessageWriter();
    writer.writeUtf8(type);
    if (type == OpenSSHSkKeyPair.ecdsaType) writer.writeUtf8('nistp256');
    writer.writeString(publicKey);
    writer.writeUtf8(application);
    return writer.takeBytes();
  }
}

class OpenSSHEd448KeyPair with OpenSSHKeyPair {
  @override
  final name = 'ssh-ed448';

  @override
  final type = 'ssh-ed448';

  /// 57-byte Ed448 public key.
  final Uint8List publicKey;

  /// 57-byte Ed448 private key seed (or 114-byte seed||pubkey as stored by
  /// OpenSSH).
  final Uint8List privateKey;

  final String comment;

  OpenSSHEd448KeyPair(this.publicKey, this.privateKey, this.comment);

  factory OpenSSHEd448KeyPair.readFrom(SSHMessageReader reader) {
    final publicKey = reader.readString();
    final privateKey = reader.readString();
    final comment = reader.readUtf8();
    return OpenSSHEd448KeyPair(publicKey, privateKey, comment);
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHEd448PublicKey(publicKey);
  }

  @override
  SSHEd448Signature sign(Uint8List data) {
    // OpenSSH stores ed448 private keys as seed (57 bytes) or seed||pub
    // (114 bytes). sign_dart expects the 57-byte seed.
    //
    // WARNING: sign_dart is an unvetted third-party dependency. All outputs
    // are validated below to guard against implementation flaws.
    final seed = privateKey.length > 57
        ? Uint8List.sublistView(privateKey, 0, 57)
        : privateKey;
    final curve = sign_dart.TwistedEdwardCurve.ed448();
    final signer = sign_dart.EdPrivateKey.fromBytes(seed, curve);
    final sig = signer.sign(data);
    if (sig.length != 114) {
      throw StateError(
        'sign_dart returned invalid Ed448 signature length: '
        '${sig.length} bytes (expected 114)',
      );
    }
    return SSHEd448Signature(sig);
  }

  @override
  void writeTo(SSHMessageWriter writer) {
    writer.writeString(publicKey);
    writer.writeString(privateKey);
    writer.writeUtf8(comment);
  }

  @override
  String toString() {
    return 'OpenSSHEd448KeyPair(comment: "$comment")';
  }
}

class OpenSSHEcdsaKeyPair with OpenSSHKeyPair {
  @override
  String get name => 'ecdsa-sha2-$curveId';

  @override
  String get type => 'ecdsa-sha2-$curveId';

  final String curveId;

  final Uint8List q;

  final BigInt d;

  final String comment;

  OpenSSHEcdsaKeyPair(this.curveId, this.q, this.d, this.comment);

  factory OpenSSHEcdsaKeyPair.readFrom(SSHMessageReader reader) {
    final curve = reader.readUtf8();
    final q = reader.readString();
    final d = reader.readMpint();
    final comment = reader.readUtf8();
    return OpenSSHEcdsaKeyPair(curve, q, d, comment);
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHEcdsaPublicKey(type: name, curveId: curveId, q: q);
  }

  @override
  SSHEcdsaSignature sign(Uint8List data) {
    late Digest hash;
    late ECDomainParameters curve;

    switch (curveId) {
      case 'nistp256':
        hash = SHA256Digest();
        curve = ECCurve_secp256r1();
        break;
      case 'nistp384':
        hash = SHA384Digest();
        curve = ECCurve_secp384r1();
        break;
      case 'nistp521':
        hash = SHA512Digest();
        curve = ECCurve_secp521r1();
        break;
      default:
        throw UnsupportedError('Unsupported curve: $curveId');
    }

    final signer = ECDSASigner(hash);

    signer.init(
      true,
      ParametersWithRandom(
        PrivateKeyParameter(ECPrivateKey(d, curve)),
        FortunaRandom()..seed(KeyParameter(randomBytes(32))),
      ),
    );

    final signature = signer.generateSignature(data) as ECSignature;
    return SSHEcdsaSignature('ecdsa-sha2-$curveId', signature.r, signature.s);
  }

  @override
  void writeTo(SSHMessageWriter writer) {
    writer.writeUtf8(curveId);
    writer.writeString(q);
    writer.writeMpint(d);
    writer.writeUtf8(comment);
  }

  @override
  String toString() {
    return 'OpenSSHEcdsaKeyPair(comment: "$comment")';
  }
}

class RsaKeyPair {
  final RsaKeyPairDEKInfo? dekInfo;

  final Uint8List keyBlob;

  const RsaKeyPair(this.dekInfo, this.keyBlob);

  factory RsaKeyPair.decode(SSHPem pem) {
    final dekInfoHeader = pem.headers['DEK-Info'];

    final dekInfo =
        dekInfoHeader != null ? RsaKeyPairDEKInfo.parse(dekInfoHeader) : null;

    final keyBlob = pem.content;

    return RsaKeyPair(dekInfo, keyBlob);
  }

  bool get isEncrypted => dekInfo != null;

  RsaPrivateKey getPrivateKeys([String? passphrase]) {
    var keyBlob = this.keyBlob;

    if (isEncrypted) {
      if (passphrase == null) {
        throw ArgumentError('passphrase is required for encrypted key');
      }
      final passphraseBytes = Utf8Encoder().convert(passphrase);
      keyBlob = _decryptPrivateKeyBlob(passphraseBytes);
    }

    try {
      return RsaPrivateKey.decode(keyBlob);
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode private key', e);
    }
  }

  Uint8List _decryptPrivateKeyBlob(Uint8List passphrase) {
    final cipher = _getCipher(dekInfo!.algorithm);

    if (cipher == null) {
      throw UnsupportedError('Unsupported cipher: ${dekInfo!.algorithm}');
    }

    final kdfHash = _deriveKey(
      Uint8List.sublistView(dekInfo!.iv, 0, 8),
      passphrase,
      cipher.keySize,
    );

    final key = Uint8List.sublistView(kdfHash, 0, cipher.keySize);

    final decryptCipher =
        cipher.createCipher(key, dekInfo!.iv, forEncryption: false);

    return decryptCipher.processAll(keyBlob);
  }

  static SSHCipherType? _getCipher(String name) {
    switch (name.toUpperCase()) {
      case 'AES-128-CBC':
        return SSHCipherType.aes128cbc;
      case 'AES-192-CBC':
        return SSHCipherType.aes192cbc;
      case 'AES-256-CBC':
        return SSHCipherType.aes256cbc;
      case 'AES-128-CTR':
        return SSHCipherType.aes128ctr;
      case 'AES-192-CTR':
        return SSHCipherType.aes192ctr;
      case 'AES-256-CTR':
        return SSHCipherType.aes256ctr;
    }
    return null;
  }

  static Uint8List _deriveKey(Uint8List salt, Uint8List data, int length) {
    final result = BytesBuilder();
    var lastHash = Uint8List(0);

    while (result.length < length) {
      final digest = MD5Digest();
      final hash = Uint8List(digest.digestSize);
      digest.reset();
      digest.update(lastHash, 0, lastHash.length);
      digest.update(data, 0, data.length);
      digest.update(salt, 0, salt.length);
      digest.doFinal(hash, 0);
      result.add(hash);
      lastHash = hash;
    }

    return result.takeBytes();
  }
}

/// Corresponds to the `DEK-Info` header in PEM.
class RsaKeyPairDEKInfo {
  final String algorithm;
  final Uint8List iv;

  RsaKeyPairDEKInfo(this.algorithm, this.iv);

  factory RsaKeyPairDEKInfo.parse(String header) {
    final parts = header.split(',');
    if (parts.length != 2) {
      throw FormatException('Invalid DEK-Info header: $header');
    }
    return RsaKeyPairDEKInfo(
      parts[0],
      Uint8List.fromList(hex.decode(parts[1])),
    );
  }

  @override
  String toString() {
    return 'RsaKeyPairDEKInfo(algorithm: $algorithm, iv: ${hex.encode(iv)})';
  }
}

class RsaPrivateKey implements SSHKeyPair, SSHRsaSignatureChoice {
  @override
  final name = 'ssh-rsa';

  /// The kind of signature this key makes ([SSHRsaSignatureType]): with
  /// SHA-256, unless it was made to sign otherwise ([signingAsRsa]).
  @override
  final String type;

  final BigInt version;
  final BigInt n;
  final BigInt e;
  final BigInt d;
  final BigInt p;
  final BigInt q;
  final BigInt exponent1;
  final BigInt exponent2;
  final BigInt coefficient;

  RsaPrivateKey(
    this.version,
    this.n,
    this.e,
    this.d,
    this.p,
    this.q,
    this.exponent1,
    this.exponent2,
    this.coefficient, {
    String type = SSHRsaSignatureType.sha256,
  }) : type = SSHRsaSignatureType.known(type);

  @override
  List<String> get rsaSignatureTypes => SSHRsaSignatureType.all;

  @override
  RsaPrivateKey signingAsRsa(String type) =>
      RsaPrivateKey(version, n, e, d, p, q, exponent1, exponent2, coefficient, type: type);

  factory RsaPrivateKey.decode(Uint8List keyBlob) {
    final parser = ASN1Parser(keyBlob);

    final sequence = parser.nextObject() as ASN1Sequence;
    if (sequence.elements.length < 9) {
      throw const FormatException('Invalid RSA private key sequence');
    }
    final version = (sequence.elements[0] as ASN1Integer).valueAsBigInteger;
    final n = (sequence.elements[1] as ASN1Integer).valueAsBigInteger;
    final e = (sequence.elements[2] as ASN1Integer).valueAsBigInteger;
    final d = (sequence.elements[3] as ASN1Integer).valueAsBigInteger;
    final p = (sequence.elements[4] as ASN1Integer).valueAsBigInteger;
    final q = (sequence.elements[5] as ASN1Integer).valueAsBigInteger;
    final exponent1 = (sequence.elements[6] as ASN1Integer).valueAsBigInteger;
    final exponent2 = (sequence.elements[7] as ASN1Integer).valueAsBigInteger;
    final coefficient = (sequence.elements[8] as ASN1Integer).valueAsBigInteger;

    return RsaPrivateKey(
      version,
      n,
      e,
      d,
      p,
      q,
      exponent1,
      exponent2,
      coefficient,
    );
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHRsaPublicKey(e, n);
  }

  /// Signs [data]; the signature is checked with the key's public half
  /// before it is given out ([signRsaChecked]).
  @override
  SSHRsaSignature sign(Uint8List data) =>
      signRsaChecked(n: n, e: e, d: d, p: p, q: q, data: data, type: type);

  /// Software RSA: signing is in-process with no IO, so async path
  /// just delegates to the sync one. Hardware-backed RSA goes through
  /// `OsAgentKeyPair` (in the app, not this package) which has its
  /// own async implementation.
  @override
  Future<SSHSignature> signAsync(Uint8List data) async => sign(data);

  @override
  String toPem() {
    final sequence = ASN1Sequence();
    sequence.add(ASN1Integer(version));
    sequence.add(ASN1Integer(n));
    sequence.add(ASN1Integer(e));
    sequence.add(ASN1Integer(d));
    sequence.add(ASN1Integer(p));
    sequence.add(ASN1Integer(q));
    sequence.add(ASN1Integer(exponent1));
    sequence.add(ASN1Integer(exponent2));
    sequence.add(ASN1Integer(coefficient));
    return SSHPem('RSA PRIVATE KEY', {}, sequence.encodedBytes).encode(64);
  }

  @override
  String toString() {
    return 'RsaPrivateKey(version: $version)';
  }
}

class EcKeyPair {
  final RsaKeyPairDEKInfo? dekInfo;

  final Uint8List keyBlob;

  const EcKeyPair(this.dekInfo, this.keyBlob);

  factory EcKeyPair.decode(SSHPem pem) {
    final dekInfoHeader = pem.headers['DEK-Info'];

    final dekInfo =
        dekInfoHeader != null ? RsaKeyPairDEKInfo.parse(dekInfoHeader) : null;

    final keyBlob = pem.content;

    return EcKeyPair(dekInfo, keyBlob);
  }

  bool get isEncrypted => dekInfo != null;

  OpenSSHEcdsaKeyPair getPrivateKeys([String? passphrase]) {
    if (isEncrypted) {
      throw UnsupportedError(
        'Encrypted EC PRIVATE KEY is not supported yet',
      );
    }

    // A passphrase given for a key that has none is not used, as OpenSSH
    // does (see OpenSSHKeyPairs.getPrivateKeys).
    try {
      return _decodeLegacyEcPrivateKey(keyBlob);
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode private key', e);
    }
  }

  OpenSSHEcdsaKeyPair _decodeLegacyEcPrivateKey(Uint8List keyBlob) {
    final parser = ASN1Parser(keyBlob);
    final sequence = parser.nextObject() as ASN1Sequence;

    if (sequence.elements.length < 2) {
      throw FormatException('Invalid EC private key sequence');
    }

    final privateKeyOctets = (sequence.elements[1] as ASN1OctetString).octets;
    final d = decodeBigIntWithSign(1, privateKeyOctets);

    Uint8List? publicPoint;

    for (var i = 2; i < sequence.elements.length; i++) {
      final element = sequence.elements[i];
      if (element.tag == 0xA1) {
        final inner = ASN1Parser(element.valueBytes()).nextObject();
        if (inner is ASN1BitString) {
          publicPoint = inner.contentBytes();
        }
      }
    }

    final curveId =
        _inferCurveId(publicPoint?.length ?? 0, privateKeyOctets.length);
    if (curveId == null) {
      throw UnsupportedError('Unsupported EC PRIVATE KEY curve');
    }

    final q = publicPoint ?? _derivePublicPoint(curveId, d);

    return OpenSSHEcdsaKeyPair(curveId, q, d, '');
  }

  String? _inferCurveId(int publicPointLength, int privateKeyLength) {
    if (publicPointLength == 65 || privateKeyLength == 32) {
      return 'nistp256';
    }
    if (publicPointLength == 97 || privateKeyLength == 48) {
      return 'nistp384';
    }
    if (publicPointLength == 133 || privateKeyLength == 66) {
      return 'nistp521';
    }
    return null;
  }

  Uint8List _derivePublicPoint(String curveId, BigInt d) {
    final curve = _curveForId(curveId);
    final point = curve.G * d;
    if (point == null) {
      throw FormatException('Failed to derive public EC point');
    }
    return point.getEncoded(false);
  }

  ECDomainParameters _curveForId(String curveId) {
    switch (curveId) {
      case 'nistp256':
        return ECCurve_secp256r1();
      case 'nistp384':
        return ECCurve_secp384r1();
      case 'nistp521':
        return ECCurve_secp521r1();
      default:
        throw UnsupportedError('Unsupported curve: $curveId');
    }
  }
}

/// Unencrypted PKCS#8 `PrivateKeyInfo` (RFC 5958, `BEGIN PRIVATE KEY`).
///
/// Supports Ed25519 (RFC 8410), RSA (RFC 8017), and NIST ECDSA curves
/// (nistp256, nistp384, nistp521; RFC 5480 / RFC 5915).
class Pkcs8KeyPair {
  static const _oidEd25519 = '1.3.101.112';
  static const _oidRsa = '1.2.840.113549.1.1.1';
  static const _oidEc = '1.2.840.10045.2.1';

  static const _curveIdByOid = <String, String>{
    '1.2.840.10045.3.1.7': 'nistp256',
    '1.3.132.0.34': 'nistp384',
    '1.3.132.0.35': 'nistp521',
  };

  final String algorithmOid;
  final ASN1Object? algorithmParameters;
  final Uint8List privateKeyOctets;
  final Uint8List? publicKeyBytes;

  const Pkcs8KeyPair({
    required this.algorithmOid,
    required this.algorithmParameters,
    required this.privateKeyOctets,
    this.publicKeyBytes,
  });

  factory Pkcs8KeyPair.decode(Uint8List derBytes) {
    try {
      final parser = ASN1Parser(derBytes);
      final sequence = parser.nextObject();
      if (sequence is! ASN1Sequence || sequence.elements.length < 3) {
        throw const FormatException('Invalid PKCS#8 PrivateKeyInfo sequence');
      }
      final versionObj = sequence.elements[0];
      if (versionObj is! ASN1Integer) {
        throw const FormatException('Invalid PKCS#8 version');
      }
      final version = versionObj.valueAsBigInteger;
      if (version != BigInt.zero && version != BigInt.one) {
        throw FormatException('Unsupported PKCS#8 version: $version');
      }
      final algSeq = sequence.elements[1];
      if (algSeq is! ASN1Sequence || algSeq.elements.isEmpty) {
        throw const FormatException('Invalid PKCS#8 AlgorithmIdentifier');
      }
      final oidObj = algSeq.elements[0];
      if (oidObj is! ASN1ObjectIdentifier) {
        throw const FormatException('Missing PKCS#8 algorithm OID');
      }
      final oid = oidObj.identifier ?? oidObj.oi.join('.');
      final params = algSeq.elements.length > 1 ? algSeq.elements[1] : null;
      final keyObj = sequence.elements[2];
      if (keyObj is! ASN1OctetString) {
        throw const FormatException('Invalid PKCS#8 privateKey field');
      }
      Uint8List? outerPublic;
      for (var i = 3; i < sequence.elements.length; i++) {
        final el = sequence.elements[i];
        // RFC 5958 v2 optional publicKey [1] IMPLICIT BIT STRING (tag 0x81).
        if (el.tag == 0x81) {
          final raw = el.valueBytes();
          if (raw.isEmpty || raw[0] != 0) {
            throw const FormatException('Invalid PKCS#8 publicKey bit string');
          }
          outerPublic = Uint8List.fromList(raw.sublist(1));
        }
      }
      return Pkcs8KeyPair(
        algorithmOid: oid,
        algorithmParameters: params,
        privateKeyOctets: keyObj.octets,
        publicKeyBytes: outerPublic,
      );
    } on SSHKeyDecodeError {
      rethrow;
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode PKCS#8 private key', e);
    }
  }

  SSHKeyPair getPrivateKey() {
    switch (algorithmOid) {
      case _oidEd25519:
        return _decodeEd25519();
      case _oidRsa:
        return _decodeRsa();
      case _oidEc:
        return _decodeEc();
      default:
        throw UnsupportedError('Unsupported PKCS#8 key algorithm: $algorithmOid');
    }
  }

  OpenSSHEd25519KeyPair _decodeEd25519() {
    try {
      if (algorithmParameters != null) {
        throw const FormatException('Ed25519 PKCS#8 parameters must be absent');
      }
      final inner = ASN1Parser(privateKeyOctets).nextObject();
      if (inner is! ASN1OctetString || inner.octets.length != 32) {
        throw const FormatException('Invalid Ed25519 CurvePrivateKey');
      }
      final seed = Uint8List.fromList(inner.octets);
      final signingKey = ed25519.SigningKey.fromSeed(seed);
      final publicKey = Uint8List.fromList(signingKey.verifyKey.asTypedList);
      final privateKey = Uint8List.fromList(signingKey.asTypedList);
      if (publicKeyBytes != null && !_bytesEqual(publicKeyBytes!, publicKey)) {
        throw const FormatException('PKCS#8 Ed25519 public key does not match seed');
      }
      return OpenSSHEd25519KeyPair(publicKey, privateKey, '');
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode PKCS#8 Ed25519 private key', e);
    }
  }

  RsaPrivateKey _decodeRsa() {
    try {
      if (algorithmParameters != null && algorithmParameters is! ASN1Null) {
        throw const FormatException('Invalid RSA PKCS#8 algorithm parameters');
      }
      return RsaPrivateKey.decode(privateKeyOctets);
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode PKCS#8 RSA private key', e);
    }
  }

  OpenSSHEcdsaKeyPair _decodeEc() {
    String? curveOid;
    if (algorithmParameters is ASN1ObjectIdentifier) {
      final oidObj = algorithmParameters! as ASN1ObjectIdentifier;
      curveOid = oidObj.identifier ?? oidObj.oi.join('.');
    }

    final ASN1Sequence innerSeq;
    try {
      final parsed = ASN1Parser(privateKeyOctets).nextObject();
      if (parsed is! ASN1Sequence || parsed.elements.length < 2) {
        throw const FormatException('Invalid PKCS#8 ECPrivateKey sequence');
      }
      innerSeq = parsed;
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode PKCS#8 EC private key', e);
    }

    Uint8List? embeddedPublic;
    try {
      for (var i = 2; i < innerSeq.elements.length; i++) {
        final el = innerSeq.elements[i];
        if (el.tag == 0xA0) {
          final paramObj = ASN1Parser(el.valueBytes()).nextObject();
          if (paramObj is ASN1ObjectIdentifier) {
            final innerOid = paramObj.identifier ?? paramObj.oi.join('.');
            if (curveOid != null && curveOid != innerOid) {
              throw const FormatException('Conflicting EC curve OIDs in PKCS#8 key');
            }
            curveOid ??= innerOid;
          }
        } else if (el.tag == 0xA1) {
          final pubObj = ASN1Parser(el.valueBytes()).nextObject();
          if (pubObj is ASN1BitString) {
            embeddedPublic = pubObj.contentBytes();
          }
        }
      }
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode PKCS#8 EC private key', e);
    }

    if (curveOid == null) {
      throw SSHKeyDecodeError('Missing EC curve OID in PKCS#8 private key');
    }
    final curveId = _curveIdByOid[curveOid];
    if (curveId == null) {
      throw UnsupportedError('Unsupported PKCS#8 EC curve: $curveOid');
    }

    try {
      final versionObj = innerSeq.elements[0];
      if (versionObj is! ASN1Integer || versionObj.valueAsBigInteger != BigInt.one) {
        throw const FormatException('Invalid ECPrivateKey version');
      }
      final dObj = innerSeq.elements[1];
      if (dObj is! ASN1OctetString || dObj.octets.isEmpty) {
        throw const FormatException('Invalid ECPrivateKey scalar');
      }
      final d = decodeBigIntWithSign(1, dObj.octets);
      final curve = _curveForId(curveId);
      if (d <= BigInt.zero || d >= curve.n) {
        throw const FormatException('EC private scalar out of range');
      }
      final derivedPoint = curve.G * d;
      if (derivedPoint == null) {
        throw const FormatException('Failed to derive public EC point');
      }
      final q = derivedPoint.getEncoded(false);

      final checkPub = embeddedPublic ?? publicKeyBytes;
      if (checkPub != null) {
        final decoded = curve.curve.decodePoint(checkPub);
        if (decoded == null || !_bytesEqual(decoded.getEncoded(false), q)) {
          throw const FormatException('PKCS#8 EC public key does not match private key');
        }
      }

      return OpenSSHEcdsaKeyPair(curveId, q, d, '');
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode PKCS#8 EC private key', e);
    }
  }

  static ECDomainParameters _curveForId(String curveId) {
    switch (curveId) {
      case 'nistp256':
        return ECCurve_secp256r1();
      case 'nistp384':
        return ECCurve_secp384r1();
      case 'nistp521':
        return ECCurve_secp521r1();
      default:
        throw UnsupportedError('Unsupported curve: $curveId');
    }
  }

  static bool _bytesEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }
}
