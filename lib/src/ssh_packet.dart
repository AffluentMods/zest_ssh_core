// SPDX-License-Identifier: MIT
import 'dart:math' show Random;
import 'dart:typed_data';

/// Cryptographically secure RNG shared across packet operations.
final Random _secureRandom = Random.secure();

/// Contains rfc4253 packet format related constants and helper functions.
abstract class SSHPacket {
  /// The maximum size of a packet taken from the other side, including the
  /// header and MAC: 256 KiB, as OpenSSH takes (its PACKET_MAX_SIZE). A
  /// server's notice before sign-in comes in one packet, and OpenSSH sends
  /// a `Banner` file of up to 1 MiB that way: one over about 34 KB ended
  /// the connection where the limit was 35000. What this side sends stays
  /// within [maxPayloadLength], the channel packet size it names.
  static const maxLength = 256 * 1024;

  /// The maximum size of uncompressed packet payload.
  static const maxPayloadLength = 32768;

  /// rfc4253 requires the total length of the packet is a multiple of 8 or
  /// the cipher block size, whichever is larger.
  static const minAlign = 8;

  /// The length of the packet header, is the sum of the lengths of the
  /// length field and the padding length field.
  static const headerLength = 5;

  /// Returns the length field of the packet. This is the number of bytes
  /// following the length field except for the MAC. [packet] can be partitial.
  static int readPacketLength(Uint8List packet) {
    return ByteData.sublistView(packet).getUint32(0);
  }

  /// Returns the length of padding at the end of the packet before the MAC.
  /// [packet] can be partitial.
  static int readPaddingLength(Uint8List packet) {
    return ByteData.sublistView(packet).getUint8(4);
  }

  /// Computes the correct padding length for the packet from [payloadLength]
  /// and [align].
  static int paddingLength(int payloadLength, {required int align}) {
    final paddingLength = align - ((payloadLength + headerLength) % align);
    // ssh padding must be at least 4 bytes
    return paddingLength < 4 ? paddingLength + align : paddingLength;
  }

  /// Returns a rfc4253 packet built from [payload] and [align] including the
  /// length field, padding length field, and padding. Without the MAC.
  ///
  /// Padding bytes are filled with cryptographically secure random data to
  /// prevent information leakage via predictable padding (RFC 4253 Section 6:
  /// "random padding ... SHOULD be random").
  static Uint8List pack(Uint8List payload, {required int align}) {
    final padding = paddingLength(payload.length, align: align);
    final header = ByteData(5);
    header.setUint32(0, 1 + payload.length + padding);
    header.setUint8(4, padding);
    final result = BytesBuilder(copy: false);
    result.add(Uint8List.view(header.buffer));
    result.add(payload);
    // RFC 4253 Section 6: padding SHOULD consist of random bytes.
    // Using all-zero padding leaks information about the cipher state.
    final paddingBytes = Uint8List(padding);
    final rng = _secureRandom;
    for (var i = 0; i < padding; i++) {
      paddingBytes[i] = rng.nextInt(256);
    }
    result.add(paddingBytes);
    return result.takeBytes();
  }
}

/// SSH packet sequence number wraps around to zero after every 2^32
/// packets.
class SSHPacketSN {
  SSHPacketSN(this._value);

  SSHPacketSN.fromZero() : _value = 0;

  var _value = 0;

  int get value => _value;

  void increase() {
    if (_value == 0xffffffff) {
      _value = 0;
    } else {
      _value++;
    }
  }

  /// Reset the sequence number to zero.
  ///
  /// Used by the Terrapin (CVE-2023-48795) strict KEX mitigation to reset
  /// both local and remote sequence numbers after the initial key exchange.
  void reset() {
    _value = 0;
  }
}
