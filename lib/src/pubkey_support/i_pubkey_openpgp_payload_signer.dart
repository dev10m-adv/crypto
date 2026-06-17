import 'dart:typed_data';

import '../core/models/crypto_key.dart';

/// Optional capability for OpenPGP providers that can sign pubkey upload proofs.
///
/// Implementations must return **armored detached signature** bytes (UTF-8 of
/// `-----BEGIN PGP SIGNATURE-----` …), which the pubkey server verifies via
/// [openpgp.js](https://openpgpjs.org/) text-mode detached verification.
///
/// Mobile [OpenPGP.signBytes] raw packet signatures are not always compatible
/// with the server's verifier; use [OpenPGP.signBytesToString] instead.
abstract interface class IPubkeyOpenPgpPayloadSigner {
  Future<Uint8List> signPubkeyPayloadProof({
    required Uint8List payloadUtf8,
    required CryptoKey signingKey,
    required String passphrase,
  });
}
