/// Immutable invocation data. The host remains responsible for SIP validation.
final class Request {
  Request({
    required this.method,
    required this.uri,
    required this.source,
    required this.listener,
    required this.transport,
    required this.revision,
    required this.transactionId,
    required this.generation,
    required this.stateSchema,
  }) {
    _text(method, 'method', 32);
    _text(uri, 'uri', 2048);
    _text(source, 'source', 512);
    _text(listener, 'listener', 256);
    if (!const ['udp', 'tcp', 'tls', 'ws', 'wss'].contains(transport)) {
      throw const FormatException('invalid transport');
    }
    _decimal(revision, 'revision');
    _decimal(generation, 'generation');
    if (transactionId != null) _text(transactionId!, 'transactionId', 256);
    if (stateSchema < 0 || stateSchema > 4294967295) {
      throw const FormatException('invalid stateSchema');
    }
  }
  final String method, uri, source, listener, transport, revision, generation;
  final String? transactionId;
  final int stateSchema;
}

void _text(String value, String name, int max) {
  if (value.isEmpty || value.length > max)
    throw FormatException('invalid $name');
  for (final c in value.codeUnits) {
    if (c < 32 || c == 127) throw FormatException('invalid $name');
  }
}

void _decimal(String value, String name) {
  if (value.isEmpty || value.length > 20)
    throw FormatException('invalid $name');
  for (final c in value.codeUnits) {
    if (c < 48 || c > 57) throw FormatException('invalid $name');
  }
  if (value.length > 1 && value.codeUnitAt(0) == 48 ||
      value.length == 20 && value.compareTo('18446744073709551615') > 0) {
    throw FormatException('invalid $name');
  }
}

sealed class Decision {
  const Decision();
}

final class Respond extends Decision {
  Respond(this.status, this.reason) {
    if (status < 100 || status > 699)
      throw const FormatException('invalid status');
    _text(reason, 'reason', 128);
    if (reason.codeUnits.any((c) => c > 126)) {
      throw const FormatException('invalid reason');
    }
  }
  final int status;
  final String reason;
}

final class Relay extends Decision {
  Relay(this.uri) {
    _text(uri, 'uri', 2048);
    if (!uri.startsWith('sip:') && !uri.startsWith('sips:'))
      throw const FormatException('invalid relay URI');
  }
  final String uri;
}

final class Drop extends Decision {
  const Drop();
}

final class ContinueNative extends Decision {
  const ContinueNative();
}
