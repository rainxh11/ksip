import '../lib/ksip.dart';
import '../example/policy.dart';

Request request(
  String method, {
  String uri = 'sip:100@sip.lab.invalid',
  String revision = '18446744073709551615',
  String transport = 'udp',
  String? transactionId,
  int stateSchema = 1,
}) => Request(
  method: method,
  uri: uri,
  source: '127.0.0.1:5060',
  listener: 'lab',
  transport: transport,
  revision: revision,
  transactionId: transactionId,
  generation: '1',
  stateSchema: stateSchema,
);
void check(bool value, String message) {
  if (!value) throw StateError(message);
}

void rejects(void Function() fn) {
  try {
    fn();
  } on FormatException {
    return;
  }
  throw StateError('expected FormatException');
}

void main() {
  final options = route(request('OPTIONS')) as Respond;
  check(options.status == 200 && options.reason == 'OK', 'OPTIONS');
  check(
    (route(request('INVITE')) as Relay).uri == 'sip:100@asterisk-a.invalid',
    'INVITE',
  );
  check(
    route(request('ACK')) is Drop && route(request('CANCEL')) is Drop,
    'ACK/CANCEL',
  );
  final other =
      route(request('INVITE', uri: 'sip:other@sip.lab.invalid')) as Respond;
  check(
    other.status == 405 && other.reason == 'Method Not Allowed',
    'unknown target',
  );
  check((route(request('BYE')) as Respond).status == 405, 'other method');
  check(request('OPTIONS').revision == '18446744073709551615', 'u64 precision');
  for (final v in ['', '-1', '01', '1.0', '18446744073709551616']) {
    rejects(() => request('OPTIONS', revision: v));
  }
  rejects(() => request('OPTIONS', transport: 'UDP'));
  rejects(() => request('OPTIONS', transactionId: 'bad\r\n'));
  rejects(() => request('OPTIONS', stateSchema: -1));
  rejects(() => Respond(700, 'bad'));
  rejects(() => Respond(200, 'x' * 129));
  rejects(() => Respond(200, 'café'));
  rejects(() => Respond(200, 'OK\r\nInjected'));
  rejects(() => Relay('https://example.invalid'));
  print('Dart policy tests passed');
}
