import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import '../lib/ksip.dart';
import 'policy.dart';

@JS('globalThis')
external JSObject get global;

String field(JSObject obj, String name) {
  final value = obj.getProperty<JSAny?>(name.toJS);
  if (value == null || !value.isA<JSString>())
    throw FormatException('invalid $name');
  return (value as JSString).toDart;
}

JSObject run(JSAny? input) {
  if (input == null || !input.isA<JSObject>())
    throw const FormatException('invalid request');
  final obj = input as JSObject;
  if (!obj.has('transactionId'))
    throw const FormatException('missing transactionId');
  final tx = obj.getProperty<JSAny?>('transactionId'.toJS);
  if (tx != null && !tx.isA<JSString>())
    throw const FormatException('invalid transactionId');
  final schema = obj.getProperty<JSAny?>('stateSchema'.toJS);
  if (schema == null || !schema.isA<JSNumber>())
    throw const FormatException('invalid stateSchema');
  final number = (schema as JSNumber).toDartDouble;
  if (!number.isFinite ||
      number < 0 ||
      number > 4294967295 ||
      number != number.truncateToDouble()) {
    throw const FormatException('invalid stateSchema');
  }
  final decision = route(
    Request(
      method: field(obj, 'method'),
      uri: field(obj, 'uri'),
      source: field(obj, 'source'),
      listener: field(obj, 'listener'),
      transport: field(obj, 'transport'),
      revision: field(obj, 'revision'),
      transactionId: tx == null ? null : (tx as JSString).toDart,
      generation: field(obj, 'generation'),
      stateSchema: number.toInt(),
    ),
  );
  final result = JSObject();
  switch (decision) {
    case Respond():
      result.setProperty('kind'.toJS, 'respond'.toJS);
      result.setProperty('status'.toJS, decision.status.toJS);
      result.setProperty('reason'.toJS, decision.reason.toJS);
    case Relay():
      result.setProperty('kind'.toJS, 'relay'.toJS);
      result.setProperty('uri'.toJS, decision.uri.toJS);
    case Drop():
      result.setProperty('kind'.toJS, 'drop'.toJS);
    case ContinueNative():
      result.setProperty('kind'.toJS, 'continue-native'.toJS);
  }
  return result;
}

void main() {
  global.setProperty('ksipRoute'.toJS, run.toJS);
}
