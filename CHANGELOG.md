# Changelog

## 1.0.0 - 2026-12-23
- First version: hybrid post-quantum handshake, streams, deadline messages, loss recovery,
  NewReno, path migration, simulator, tests, experiments, Tamarin model.
- Fixed before release: cookie check failed when the clock was in the first 30 s epoch;
  handshake resends could exceed the 3x amplification limit; messages over 884 bytes
  blocked the send queue and stream packets were under-filled; timer-only ACKs slowed
  window growth (now every 2nd packet).
