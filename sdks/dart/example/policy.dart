import '../lib/ksip.dart';

/// Edit this ordinary synchronous Dart function to change routing policy.
Decision route(Request request) {
  if (request.method == 'OPTIONS') return Respond(200, 'OK');
  if (request.method == 'ACK' || request.method == 'CANCEL')
    return const Drop();
  if (request.method == 'INVITE' && request.uri == 'sip:100@sip.lab.invalid') {
    return Relay('sip:100@asterisk-a.invalid');
  }
  return Respond(405, 'Method Not Allowed');
}
