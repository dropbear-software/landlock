import 'dart:convert';

import 'package:landlock/landlock.dart';

void main() {
  final probe = Landlock.probe();
  switch (probe) {
    case LandlockProbeSupported(
        :final abiVersion,
        :final errataBitmask,
        :final canEnforceTsync,
      ):
      print(
        'Landlock supported: ABI v$abiVersion '
        '(errata=0x${errataBitmask.toRadixString(16)}, '
        'canEnforceTsync=$canEnforceTsync)',
      );
    case LandlockUnsupported(
        :final reason,
        :final message,
        :final detectedAbiVersion,
      ):
      print(
        'Landlock unsupported (${reason.code}, '
        'detectedAbi=${detectedAbiVersion ?? "none"}): $message',
      );
  }

  final validation =
      (Landlock.abiV8()..allowReadDirs(<String>['.'])).validate();
  switch (validation) {
    case LandlockValid(:final snapshot):
      print('Dry-run validation succeeded:');
      print(jsonEncode(snapshot.toMap()));
    case LandlockPartiallyValid(
        :final snapshot,
        :final requestedAbiVersion,
        :final effectiveAbiVersion,
      ):
      print(
        'Dry-run validation partially supported '
        '(requested ABI v$requestedAbiVersion -> effective ABI v$effectiveAbiVersion):',
      );
      print(jsonEncode(snapshot.toMap()));
    case LandlockUnsupported(:final reason, :final message):
      print('Dry-run validation skipped (${reason.code}): $message');
  }
}
