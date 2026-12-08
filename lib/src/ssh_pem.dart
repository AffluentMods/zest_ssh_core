// SPDX-License-Identifier: MIT
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

class SSHPem {
  final String type;

  final Map<String, String> headers;

  final Uint8List content;

  SSHPem(this.type, this.headers, this.content);

  static const _pemHeaderBegin = '-----BEGIN ';
  static const _pemFooterBegin = '-----END ';
  static const _pemEnd = '-----';

  factory SSHPem.decode(String pem) {
    final cleaned = pem.replaceAll('\uFEFF', '').replaceAll('\u00A0', ' ').trim();
    final lines = cleaned
        .split(RegExp(r"\r?\n"))
        .map((line) => line.trim())
        .where((line) => line.isNotEmpty)
        .toList();
    if (lines.isEmpty) {
      throw FormatException('PEM header must start with $_pemHeaderBegin');
    }

    // Pasted keys sometimes lose line breaks so the header, body, or footer
    // share a line separated by spaces. Split them cleanly before validating.
    if (lines.first.startsWith(_pemHeaderBegin)) {
      final headerEnd = lines.first.indexOf(_pemEnd, _pemHeaderBegin.length);
      if (headerEnd != -1 && headerEnd + _pemEnd.length < lines.first.length) {
        final head = lines.first.substring(0, headerEnd + _pemEnd.length);
        final rest = lines.first.substring(headerEnd + _pemEnd.length).trim();
        lines[0] = head;
        if (rest.isNotEmpty) lines.insert(1, rest);
      }
    }
    if (lines.length >= 2) {
      final footerStart = lines.last.lastIndexOf(_pemFooterBegin);
      if (footerStart > 0) {
        final before = lines.last.substring(0, footerStart).trim();
        final foot = lines.last.substring(footerStart).trim();
        lines[lines.length - 1] = foot;
        if (before.isNotEmpty) lines.insert(lines.length - 1, before);
      }
    }

    final header = lines.first;
    final footer = lines.last;

    if (!header.startsWith(_pemHeaderBegin)) {
      throw FormatException('PEM header must start with $_pemHeaderBegin');
    }
    if (!footer.startsWith(_pemFooterBegin)) {
      throw FormatException('PEM footer must start with $_pemFooterBegin');
    }
    if (!header.endsWith(_pemEnd)) {
      throw FormatException('PEM header must end with $_pemEnd');
    }
    if (!footer.endsWith(_pemEnd)) {
      throw FormatException('PEM footer must end with $_pemEnd');
    }

    final type = header.substring(
      _pemHeaderBegin.length,
      header.length - _pemEnd.length,
    );
    final footerType = footer.substring(
      _pemFooterBegin.length,
      footer.length - _pemEnd.length,
    );

    if (type != footerType) {
      throw FormatException('Type mismatch: $type != $footerType');
    }

    final pemHeader = <String, String>{};

    final pemBodyLines = <String>[];

    for (final line in lines.sublist(1, lines.length - 1)) {
      if (line.isEmpty) {
        continue;
      }

      if (line.contains(':')) {
        if (pemBodyLines.isNotEmpty) {
          throw FormatException('Unexpected header line: $line');
        } else {
          final parts = line.split(':');
          pemHeader[parts[0].trim()] = parts[1].trim();
          continue;
        }
      }

      pemBodyLines.add(line.replaceAll(RegExp(r'\s+'), ''));
    }

    final pemBody = pemBodyLines.join('');

    final content = base64.decode(pemBody);

    return SSHPem(type, pemHeader, content);
  }

  String encode([int lineLength = 64]) {
    final encoded = base64.encode(content);
    final builder = StringBuffer();
    builder.writeln('-----BEGIN $type-----');
    for (var i = 0; i < encoded.length; i += lineLength) {
      final chunk = encoded.substring(i, min(i + lineLength, encoded.length));
      builder.writeln(chunk);
    }
    builder.writeln('-----END $type-----');
    return builder.toString();
  }

  @override
  String toString() {
    return 'SSHPem($type, length: ${content.length})';
  }
}
