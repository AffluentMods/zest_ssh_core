// SPDX-License-Identifier: MIT
import 'dart:convert';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:zest_ssh_core/dartssh2.dart';
import 'package:zest_ssh_core/src/hostkey/hostkey_ecdsa.dart';
import 'package:test/test.dart';

import '../test_utils.dart';

void main() {
  final rsaPrivate = fixture('ssh-rsa/id_rsa');
  final rsaPrivateOpenSSH = fixture('ssh-rsa/id_rsa.openssh');

  final rsaPrivateEncrypted = fixture('ssh-rsa-passphrase/id_rsa');
  final rsaPassphrase = fixture('ssh-rsa-passphrase/passphrase');

  final ecdsaNistP256Private = fixture('ecdsa-sha2-nistp256/id_ecdsa');
  final ecdsaNistP384Private = fixture('ecdsa-sha2-nistp384/id_ecdsa');
  final ecdsaNistP521Private = fixture('ecdsa-sha2-nistp521/id_ecdsa');

  final ed25519Private = fixture('ssh-ed25519/id_ed25519');
  final ed25519PrivateEncrypted = fixture('ssh-ed25519-passphrase/id_ed25519');
  final ed25519PrivatePassphrase = fixture('ssh-ed25519-passphrase/passphrase');

  const legacyEcPrivateKey = '''-----BEGIN EC PRIVATE KEY-----
MIIBaAIBAQQg7TXJD04t4e/CrwIdaxF1FJ+PSF0kTzMQs5TOp9L0MvKggfowgfcC
AQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////
MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr
vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEE
axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54W
K84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8
YyVRAgEBoUQDQgAEQ3EUZAOS4yK43BKX5gl1BPUWPN3CsU0xrptfxnItUD34jPc0
ybMM3pZ6HeBa89ariwVsl/wCYzZfgR64JAC1nQ==
-----END EC PRIVATE KEY-----''';

  const legacyEcPublicKey =
      'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBENxFGQDkuMiuNwSl+YJdQT1FjzdwrFNMa6bX8ZyLVA9+Iz3NMmzDN6Weh3gWvPWq4sFbJf8AmM2X4EeuCQAtZ0= ecdsa 256-083024';

  final legacyEcPrivateKeyWithoutPublic = () {
    final pem = SSHPem.decode(legacyEcPrivateKey);
    final sequence = ASN1Parser(pem.content).nextObject() as ASN1Sequence;
    final stripped = ASN1Sequence();
    for (final element in sequence.elements) {
      if (element.tag != 0xA1) {
        stripped.add(element);
      }
    }
    return SSHPem('EC PRIVATE KEY', {}, stripped.encodedBytes).encode(64);
  }();

  final legacyEcPrivateKeyEncrypted = () {
    final lines = legacyEcPrivateKey.trim().split('\n');
    final body = lines.sublist(1, lines.length - 1).join('\n');
    return '''-----BEGIN EC PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,74E0BC77BE064544

$body
-----END EC PRIVATE KEY-----''';
  }();

  const malformedEcPrivateKey = '''-----BEGIN EC PRIVATE KEY-----
MAA=
-----END EC PRIVATE KEY-----''';

  test('SSHKeyPair.fromPem works with RSA private key', () async {
    final pem = rsaPrivate;
    final keypair = SSHKeyPair.fromPem(pem);
    expect(keypair.length, 1);
    expect(keypair.single, isA<RsaPrivateKey>());
  });

  test('SSHKeyPair.fromPem works with ECdSA private key', () async {
    final pem = ecdsaNistP256Private;
    final keypair = SSHKeyPair.fromPem(pem);
    expect(keypair.length, 1);
    expect(keypair.single, isA<OpenSSHEcdsaKeyPair>());
  });

  test('SSHKeyPair.fromPem works with ECDSA nistp384 private key', () async {
    final pem = ecdsaNistP384Private;
    final keypairs = SSHKeyPair.fromPem(pem);

    expect(keypairs.length, 1);
    final keypair = keypairs.single as OpenSSHEcdsaKeyPair;
    expect(keypair.curveId, 'nistp384');
  });

  test('SSHKeyPair.fromPem works with ECDSA nistp521 private key', () async {
    final pem = ecdsaNistP521Private;
    final keypairs = SSHKeyPair.fromPem(pem);

    expect(keypairs.length, 1);
    final keypair = keypairs.single as OpenSSHEcdsaKeyPair;
    expect(keypair.curveId, 'nistp521');
  });

  test('SSHKeyPair.fromPem works with Ed25519 private key', () async {
    final pem = ed25519Private;
    final keypairs = SSHKeyPair.fromPem(pem);
    expect(keypairs.length, 1);
    expect(keypairs.single, isA<OpenSSHEd25519KeyPair>());
  });

  test('SSHKeyPair.fromPem works with legacy EC PRIVATE KEY format', () async {
    final keypairs = SSHKeyPair.fromPem(legacyEcPrivateKey);
    expect(keypairs.length, 1);
    final keypair = keypairs.single as OpenSSHEcdsaKeyPair;

    expect(keypair.curveId, 'nistp256');

    final publicBlob = base64.decode(legacyEcPublicKey.split(' ')[1]);
    final publicKey = SSHEcdsaPublicKey.decode(Uint8List.fromList(publicBlob));

    expect(keypair.q, publicKey.q);
  });

  test(
    'SSHKeyPair.fromPem works with legacy EC PRIVATE KEY without embedded public key',
    () async {
      final keypairs = SSHKeyPair.fromPem(legacyEcPrivateKeyWithoutPublic);
      expect(keypairs.length, 1);
      final keypair = keypairs.single as OpenSSHEcdsaKeyPair;

      final publicBlob = base64.decode(legacyEcPublicKey.split(' ')[1]);
      final publicKey =
          SSHEcdsaPublicKey.decode(Uint8List.fromList(publicBlob));

      expect(keypair.curveId, 'nistp256');
      expect(keypair.q, publicKey.q);
    },
  );

  // A passphrase given for a key that has none is not used, as OpenSSH does:
  // one left saved beside a key whose passphrase was removed on another
  // device must not make the key unreadable (it did: "key unreadable" at
  // every sign-in).
  test('SSHKeyPair.fromPem opens unencrypted OpenSSH and RSA keys given a passphrase', () {
    for (final pem in [fixture('ssh-ed25519/id_ed25519'), rsaPrivateOpenSSH, rsaPrivate]) {
      final withOne = SSHKeyPair.fromPem(pem, 'left behind');
      final without = SSHKeyPair.fromPem(pem);
      expect(withOne.single.toPublicKey().encode(), without.single.toPublicKey().encode());
    }
  });

  test('SSHKeyPair.fromPem opens an unencrypted EC PRIVATE KEY given a passphrase', () {
    final withOne = SSHKeyPair.fromPem(legacyEcPrivateKey, 'test');
    final without = SSHKeyPair.fromPem(legacyEcPrivateKey);
    expect(withOne.single.toPublicKey().encode(), without.single.toPublicKey().encode());
  });

  test('SSHKeyPair.isEncryptedPem detects encrypted EC PRIVATE KEY', () {
    expect(SSHKeyPair.isEncryptedPem(legacyEcPrivateKeyEncrypted), isTrue);
  });

  test('SSHKeyPair.fromPem rejects encrypted EC PRIVATE KEY for now', () {
    expect(
      () => SSHKeyPair.fromPem(legacyEcPrivateKeyEncrypted),
      throwsA(isA<UnsupportedError>()),
    );
  });

  test('SSHKeyPair.fromPem throws decode error on malformed EC PRIVATE KEY',
      () {
    expect(
      () => SSHKeyPair.fromPem(malformedEcPrivateKey),
      throwsA(isA<SSHKeyDecodeError>()),
    );
  });

  test('SSHKeyPair.isEncryptedPem works with RSA private key', () async {
    final pem = rsaPrivate;
    final pemEncrypted = rsaPrivateEncrypted;
    expect(SSHKeyPair.isEncryptedPem(pem), false);
    expect(SSHKeyPair.isEncryptedPem(pemEncrypted), true);
  });

  test('SSHKeyPair.isEncryptedPem works with ed25519 private key', () async {
    final pem = ed25519Private;
    final pemEncrypted = ed25519PrivateEncrypted;
    expect(SSHKeyPair.isEncryptedPem(pem), false);
    expect(SSHKeyPair.isEncryptedPem(pemEncrypted), true);
  });

  test('SSHKeyPair.fromPem can decrypt RSA private key', () async {
    final pem = rsaPrivateEncrypted;
    final passphrase = rsaPassphrase;
    final keypair = SSHKeyPair.fromPem(pem, passphrase);
    expect(keypair.length, 1);
    expect(keypair.single, isA<RsaPrivateKey>());
    expect(keypair.single.toPem(), rsaPrivate);
  });

  test('SSHKeyPair.fromPem can decrypt ed25519 private key', () async {
    final pem = ed25519PrivateEncrypted;
    final passphrase = ed25519PrivatePassphrase;
    final keypairs = SSHKeyPair.fromPem(pem, passphrase);
    expect(keypairs.length, 1);
    expect(keypairs.single, isA<OpenSSHEd25519KeyPair>());
  });

  test('SSHKeyPair.fromPem with wrong passphrase throws on RSA key', () async {
    final pem = rsaPrivateEncrypted;
    final passphrase = 'wrong';
    expect(
      () => SSHKeyPair.fromPem(pem, passphrase),
      throwsA(isA<SSHKeyDecodeError>()),
    );
  });

  test('SSHKeyPair.fromPem with wrong passphrase throws on ed25519', () async {
    final pem = ed25519PrivateEncrypted;
    final passphrase = 'wrong';
    expect(
      () => SSHKeyPair.fromPem(pem, passphrase),
      throwsA(isA<SSHKeyDecodeError>()),
    );
  });

  test('RsaPrivateKey.toPem() works', () async {
    final pem = rsaPrivate;
    final keypair = SSHKeyPair.fromPem(pem).single;
    expect(keypair.toPem(), pem);
  });

  test('OpenSSHRsaKeyPair.toPem() works', () async {
    final pem1 = rsaPrivateOpenSSH;
    final keypair1 = SSHKeyPair.fromPem(pem1).single as OpenSSHRsaKeyPair;

    final pem2 = keypair1.toPem();
    final keypair2 = SSHKeyPair.fromPem(pem2).single as OpenSSHRsaKeyPair;

    expect(pem1.length, pem2.length);

    final dataToSign = Uint8List.fromList('random-data-to-sign'.codeUnits);
    final signature1 = keypair1.sign(dataToSign);
    final signature2 = keypair2.sign(dataToSign);

    expect(signature1.type, signature2.type);
    expect(signature1.signature, signature2.signature);
  });

  test('OpenSSHEcdsaKeyPair.toPem() works', () async {
    final pem1 = ecdsaNistP256Private;
    final keypair1 = SSHKeyPair.fromPem(pem1).single as OpenSSHEcdsaKeyPair;

    final pem2 = keypair1.toPem();
    final keypair2 = SSHKeyPair.fromPem(pem2).single as OpenSSHEcdsaKeyPair;

    expect(pem1.length, pem2.length);

    expect(keypair1.curveId, keypair2.curveId);
    expect(keypair1.d, keypair2.d);
    expect(keypair1.q, keypair2.q);
  });

  test('OpenSSHEcdsaKeyPair.toPem() works for nistp384', () async {
    final pem1 = ecdsaNistP384Private;
    final keypair1 = SSHKeyPair.fromPem(pem1).single as OpenSSHEcdsaKeyPair;

    final pem2 = keypair1.toPem();
    final keypair2 = SSHKeyPair.fromPem(pem2).single as OpenSSHEcdsaKeyPair;

    expect(keypair1.curveId, keypair2.curveId);
    expect(keypair1.d, keypair2.d);
    expect(keypair1.q, keypair2.q);
  });

  test('OpenSSHEcdsaKeyPair.toPem() works for nistp521', () async {
    final pem1 = ecdsaNistP521Private;
    final keypair1 = SSHKeyPair.fromPem(pem1).single as OpenSSHEcdsaKeyPair;

    final pem2 = keypair1.toPem();
    final keypair2 = SSHKeyPair.fromPem(pem2).single as OpenSSHEcdsaKeyPair;

    expect(keypair1.curveId, keypair2.curveId);
    expect(keypair1.d, keypair2.d);
    expect(keypair1.q, keypair2.q);
  });

  test('OpenSSHEd25519KeyPair.toPem() works', () async {
    final pem1 = ed25519Private;
    final keypair1 = SSHKeyPair.fromPem(pem1).single as OpenSSHEd25519KeyPair;

    final pem2 = keypair1.toPem();
    final keypair2 = SSHKeyPair.fromPem(pem2).single as OpenSSHEd25519KeyPair;

    expect(pem1.length, pem2.length);

    final dataToSign = Uint8List.fromList('random-data-to-sign'.codeUnits);
    final signature1 = keypair1.sign(dataToSign);
    final signature2 = keypair2.sign(dataToSign);

    expect(signature1.signature, signature2.signature);
  });

  group('OpenSSHBcryptKdfOptions.decode rounds bound', () {
    // Regression: 1.6.0's SSH-core hardening added a `rounds > 64` ceiling on
    // decode, which rejected every passphrase-protected key created with a
    // non-default KDF cost. `ssh-keygen -a 100` is common for hardened keys,
    // and those failed to load with
    // "OpenSSH key bcrypt rounds out of range: 100 (expected 1-64)".
    // The ceiling is now 1000 (since a security review of August 2026).
    Uint8List encodeKdf(int rounds) =>
        OpenSSHBcryptKdfOptions(Uint8List(16), rounds).encode();

    test('accepts the ssh-keygen default of 16 rounds', () {
      expect(OpenSSHBcryptKdfOptions.decode(encodeKdf(16)).rounds, 16);
    });

    test('accepts hardened keys (ssh-keygen -a 100)', () {
      expect(OpenSSHBcryptKdfOptions.decode(encodeKdf(100)).rounds, 100);
    });

    test('accepts up to the 1000-round ceiling', () {
      expect(OpenSSHBcryptKdfOptions.decode(encodeKdf(1000)).rounds, 1000);
    });

    test('rejects a zero or DoS-sized round count', () {
      expect(() => OpenSSHBcryptKdfOptions.decode(encodeKdf(0)),
          throwsFormatException);
      expect(() => OpenSSHBcryptKdfOptions.decode(encodeKdf(1001)),
          throwsFormatException);
    });
  });

  group('PKCS#8 PRIVATE KEY support', () {
    // Throwaway test keys generated with OpenSSL and cross-checked with ssh-keygen -y.
    const pkcs8Ed25519 = '''-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEICb9Rh1Z8TTJOSXp/SWbFjcxcXr5AoF7NhjJI10Chryn
-----END PRIVATE KEY-----''';
    const pkcs8Ed25519Pub =
        'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAII17MoTdTpHOuzlxuXp1WRLGxFLljPy2u7nhh9jsdOVd';

    const pkcs8Rsa = '''-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCU9JwH7VU4aTk3
ZLN6z/J3SOYwf5nt/xK8PAGxe0SyKbkdMGL8XOUk7l0zGmridXY92SYR1AnXT64v
lQJSPu7t1xpOTIEb9J8RYtqhEQgGUN58V5AYmV7PZmR3DP1BLcil2Sg3VUZzMZ+r
HXhP+z48FvmBozXr7OBkJJi4evF10DEhFB1kY6tHfTpkHgw+iXNBFqM4ReiS6rJS
NAIYQgdjByIUH6bBdoUPWOxplut5ne5ebn7ico44Lw7fOzQeLGnNJHMF+pYjv5Vf
ynfJ1/k5CXJUIm49A/NYcSAwD2UL6qFhZTyWMffZ5gD+XayhEsi1Qf/E3paeFcCp
4zMrW+jdAgMBAAECggEAE9q894OHgfLomP0XvU19fK/fWuSPQH1o4mU/Noh/Qh40
mfLqpse9FVyeWKLzT0cn4RuSKvsv6p6o0ZfTjOHtmA89ZuVkqjTDhR4/lQt/ndPm
q/1B7D15OTzlNEcrdKYlIhIdfa6kqtMY/MZ7VHHhPEI1tLVsCQv0ZvTH1IMyryjC
bHSUcTwQcmeDme5dVfWFMTjw4aTcwytdsiMIwAfpOF4LkoE+cxNA0zjQJjPPbK60
2e1o/lG/vgxmXmZpyqgdFaiOasNcdaJVJy72Z/4OYiOxfIEYq0ObT7AsIPDZTBpT
bMoPhMBlfCBl0Pc6SSBlwPMWUsRArlrX6GecDE19kwKBgQDE1Bu0jzODChPTmwaM
ZarGpVXeURwzn2hYqFhPChEhOSZgWpv4dv4kv6K0ClYP3dFe1bmqiJeJJB0qVr9V
HBQW7lngJEjPMaDsMOi36dc3Fl1pS5pJPcMhwSEI3dVKT8Pxrl34DR6hYjeLDh2S
HS8Kf49f4Th7rjzPVyJNlF8lhwKBgQDBvDM24vnr8b7bVf6gLS/COpnGXaOEzQ5r
uvsLkkghkp+Y5n1HY6NMHtcp4UTxOMVwO0mlbQOuAJ8TS9eT5UaPoLA5yGy9szEd
c/s2qsFuroQ/xUXV1PE8otwavyRtBtzGyfIk2MogC8+E6u4dDe3E4ZwUmn/kYZUI
nTCCTfxXewKBgB3H6hk7wZOGJtHRlwAPMfO0eHWW2CmHaQZhEluDLmxUdVYG36qM
do+g30FWfwcPjOpIdDs1R5hcen05euGpyfBeSAL9+nY/EBYsoEmTfBi9rYyM/98t
FSU6T4FD7027G+6pb1ZkxcmtTrIfhKHjAIcaHdtn/F/aUSEeEfajCHJpAoGAXTig
8CUxmw3dB4+OkSaNF4m5GtFN8IX3DXGQgRXnbXgvIZSu7Z4NIoCoifdihCwMHR/6
JQaawax83v0cg4bMeCobAgLmCDXkSUbYt4pcv1RsQH89RlJLriCzho85CNlHfMQJ
px9FyzvDpDKjVwmvwo/I2cUqCwvFebqhb+H0rWcCgYEAsIYGf5h5HW+YWWvBoU31
LRzEtp+Jo97gNXjr8Nl7EpZqP5MooJXIATmwSPIbgWeI3cfdPHzKGKW6HNvDoTaA
sG81BV7v9BLT2yDwVQUDAAldgSfmIABe750NK4k763wvpVnBlaXwTlJJSXkpaABx
pvdrHvoUEOtdTg/dmW7CVvY=
-----END PRIVATE KEY-----''';
    const pkcs8RsaPub =
        'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCU9JwH7VU4aTk3ZLN6z/J3SOYwf5nt/xK8PAGxe0SyKbkdMGL8XOUk7l0zGmridXY92SYR1AnXT64vlQJSPu7t1xpOTIEb9J8RYtqhEQgGUN58V5AYmV7PZmR3DP1BLcil2Sg3VUZzMZ+rHXhP+z48FvmBozXr7OBkJJi4evF10DEhFB1kY6tHfTpkHgw+iXNBFqM4ReiS6rJSNAIYQgdjByIUH6bBdoUPWOxplut5ne5ebn7ico44Lw7fOzQeLGnNJHMF+pYjv5VfynfJ1/k5CXJUIm49A/NYcSAwD2UL6qFhZTyWMffZ5gD+XayhEsi1Qf/E3paeFcCp4zMrW+jd';

    const pkcs8P256 = '''-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgL2QJWafl85GjcYh5
ZLLi3u08Aol4BjiV0Go7pQo8A7uhRANCAATdwrZpEWeM3tCB7ejn2k04udyj7nmX
QeZ9o/qHcphqxgaGJK4X6igJxKepLAOXoYPFTn+MBgyySESVB0c1N1wj
-----END PRIVATE KEY-----''';
    const pkcs8P256Pub =
        'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBN3CtmkRZ4ze0IHt6OfaTTi53KPueZdB5n2j+odymGrGBoYkrhfqKAnEp6ksA5ehg8VOf4wGDLJIRJUHRzU3XCM=';

    const pkcs8P384 = '''-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDMAp7O4JFxxowO3iGs
bMlMIeV30waCUdXb11N55a5bFHe9YToVUMLt6QKG0L2wzU+hZANiAASXTY1iiPYl
4GXJvef6gIq67q9rcsVZzncJxFEMvJ8zct2GFOhqyrx9GUrcU6YYvZO7YY80eEOX
b+Td4Eruh0lMDPrY1jZPgawd62XWX8CKtx5nEBIk0GUFRYaKin2fouI=
-----END PRIVATE KEY-----''';
    const pkcs8P384Pub =
        'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJdNjWKI9iXgZcm95/qAirrur2tyxVnOdwnEUQy8nzNy3YYU6GrKvH0ZStxTphi9k7thjzR4Q5dv5N3gSu6HSUwM+tjWNk+BrB3rZdZfwIq3HmcQEiTQZQVFhoqKfZ+i4g==';

    const pkcs8P521 = '''-----BEGIN PRIVATE KEY-----
MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIBoDMNfMRNfNrKXsNp
WzH4IjMTF6NV9mmQLlYhGAMMHV+EOBoTDYRuQ2Ye1ivmhduE+Kx69v4K+XAvnXDx
DNGX0zKhgYkDgYYABAECWsC10T9dK+XSzrsngXLNa2l5EDh9rIyI+AHXJ/MOsUMI
Yd9YghHENW9kbmqJq2womnVqEVhzqf+IeU6VcAfL0gHU9ziaIGqLV7t19iRJvfGx
hRaE4SyVg/eDyOsMfxPrVm6ej8u7UojS8p0mmdg20k1JLfBb0WuYWzwsviKQ8Ixh
Lw==
-----END PRIVATE KEY-----''';
    const pkcs8P521Pub =
        'ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAECWsC10T9dK+XSzrsngXLNa2l5EDh9rIyI+AHXJ/MOsUMIYd9YghHENW9kbmqJq2womnVqEVhzqf+IeU6VcAfL0gHU9ziaIGqLV7t19iRJvfGxhRaE4SyVg/eDyOsMfxPrVm6ej8u7UojS8p0mmdg20k1JLfBb0WuYWzwsviKQ8IxhLw==';

    const pkcs8X25519 = '''-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIJAsA6YyV+PCYWnbxYGC7NplYO1BC01IBrr/WIblRedL
-----END PRIVATE KEY-----''';

    String pubLine(SSHKeyPair pair) =>
        '${pair.name} ${base64.encode(pair.toPublicKey().encode())}';

    test('reads PKCS#8 Ed25519, matches ssh-keygen public key, and signs', () {
      expect(SSHKeyPair.isEncryptedPem(pkcs8Ed25519), isFalse);
      final pair = SSHKeyPair.fromPem(pkcs8Ed25519).single as OpenSSHEd25519KeyPair;
      expect(pubLine(pair), pkcs8Ed25519Pub);
      final data = Uint8List.fromList('sign-me-ed25519'.codeUnits);
      final sig = pair.sign(data);
      expect(sig.signature.length, 64);
      // Leftover passphrase ignored on unencrypted PKCS#8 key.
      expect(pubLine(SSHKeyPair.fromPem(pkcs8Ed25519, 'unused').single), pkcs8Ed25519Pub);
      // Can be rewritten into OpenSSH format.
      final rewritten = OpenSSHKeyFile.rewrite(pkcs8Ed25519);
      expect(pubLine(SSHKeyPair.fromPem(rewritten).single), pkcs8Ed25519Pub);
    });

    test('reads PKCS#8 RSA, matches ssh-keygen public key, and signs', () {
      expect(SSHKeyPair.isEncryptedPem(pkcs8Rsa), isFalse);
      final pair = SSHKeyPair.fromPem(pkcs8Rsa).single as RsaPrivateKey;
      expect(pubLine(pair), pkcs8RsaPub);
      final data = Uint8List.fromList('sign-me-rsa'.codeUnits);
      final sig = pair.sign(data);
      expect(sig.type, 'rsa-sha2-256');
      final rewritten = OpenSSHKeyFile.rewrite(pkcs8Rsa);
      expect(pubLine(SSHKeyPair.fromPem(rewritten).single), pkcs8RsaPub);
    });

    test('reads PKCS#8 EC (nistp256, nistp384, nistp521), matches ssh-keygen, and signs', () {
      for (final (pem, expectedPub, expectedCurve) in [
        (pkcs8P256, pkcs8P256Pub, 'nistp256'),
        (pkcs8P384, pkcs8P384Pub, 'nistp384'),
        (pkcs8P521, pkcs8P521Pub, 'nistp521'),
      ]) {
        expect(SSHKeyPair.isEncryptedPem(pem), isFalse);
        final pair = SSHKeyPair.fromPem(pem).single as OpenSSHEcdsaKeyPair;
        expect(pair.curveId, expectedCurve);
        expect(pubLine(pair), expectedPub);
        final sig = pair.sign(Uint8List.fromList('sign-me-$expectedCurve'.codeUnits));
        expect(sig.type, 'ecdsa-sha2-$expectedCurve');
        final rewritten = OpenSSHKeyFile.rewrite(pem);
        expect(pubLine(SSHKeyPair.fromPem(rewritten).single), expectedPub);
      }
    });

    test('reads PKCS#8 EC key without embedded public key', () {
      final pem = SSHPem.decode(pkcs8P256);
      final outer = ASN1Parser(pem.content).nextObject() as ASN1Sequence;
      final innerSeq = ASN1Parser((outer.elements[2] as ASN1OctetString).octets).nextObject() as ASN1Sequence;
      final strippedInner = ASN1Sequence();
      for (final el in innerSeq.elements) {
        if (el.tag != 0xA1) strippedInner.add(el);
      }
      final rebuiltOuter = ASN1Sequence()
        ..add(outer.elements[0])
        ..add(outer.elements[1])
        ..add(ASN1OctetString(strippedInner.encodedBytes));
      final strippedPem = SSHPem('PRIVATE KEY', {}, rebuiltOuter.encodedBytes).encode(64);
      final pair = SSHKeyPair.fromPem(strippedPem).single as OpenSSHEcdsaKeyPair;
      expect(pair.curveId, 'nistp256');
      expect(pubLine(pair), pkcs8P256Pub);
    });

    test('rejects unsupported PKCS#8 algorithm with UnsupportedError', () {
      expect(
        () => SSHKeyPair.fromPem(pkcs8X25519),
        throwsA(isA<UnsupportedError>().having((e) => e.message, 'message', contains('1.3.101.110'))),
      );
    });

    test('rejects malformed PKCS#8 with SSHKeyDecodeError', () {
      const bad = '-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----';
      expect(() => SSHKeyPair.fromPem(bad), throwsA(isA<SSHKeyDecodeError>()));
    });

    test('ignores stray spaces when pasting PEM keys', () {
      // Spaces around lines, tabs, NBSP, and spaces inside base64 lines.
      final withSpaces = ed25519Private
          .split('\n')
          .map((l) => l.startsWith('-----') ? '  $l  \t' : '  ${l.length > 10 ? '${l.substring(0, 10)}   \u00A0${l.substring(10)}' : l}  ')
          .join('\n');
      final fromSpaces = SSHKeyPair.fromPem('\uFEFF$withSpaces').single;
      final clean = SSHKeyPair.fromPem(ed25519Private).single;
      expect(fromSpaces.toPublicKey().encode(), clean.toPublicKey().encode());

      // Single-line space-collapsed paste.
      final oneLine = pkcs8Ed25519.replaceAll('\n', '   ');
      expect(pubLine(SSHKeyPair.fromPem(oneLine).single), pkcs8Ed25519Pub);

      // Encrypted legacy RSA PEM with leading/trailing spaces on every line.
      final encWithSpaces = rsaPrivateEncrypted.split('\n').map((l) => '  $l  ').join('\n');
      expect(SSHKeyPair.isEncryptedPem(encWithSpaces), isTrue);
      expect(SSHKeyPair.fromPem(encWithSpaces, rsaPassphrase).single.toPem(), rsaPrivate);
    });

    test('corrupt unencrypted OpenSSH key throws SSHKeyDecodeError, not SSHKeyDecryptError', () {
      final pem = SSHPem.decode(ed25519Private);
      final pairs = OpenSSHKeyPairs.decode(pem.content);
      final broken = Uint8List.fromList(pairs.privateKeyBlob);
      broken[0] ^= 0xFF; // break checkInt1 != checkInt2 on an unencrypted key
      final brokenPem = OpenSSHKeyPairs(
        cipherName: pairs.cipherName,
        kdfName: pairs.kdfName,
        kdfOptions: pairs.kdfOptions,
        publicKeys: pairs.publicKeys,
        privateKeyBlob: broken,
      ).toPem();
      expect(SSHKeyPair.isEncryptedPem(brokenPem), isFalse);
      expect(
        () => SSHKeyPair.fromPem(brokenPem),
        throwsA(allOf(isA<SSHKeyDecodeError>(), isNot(isA<SSHKeyDecryptError>()))),
      );
      expect(
        () => OpenSSHKeyFile.open(brokenPem),
        throwsA(allOf(isA<SSHKeyDecodeError>(), isNot(isA<SSHKeyDecryptError>()))),
      );
    });
  });
}
