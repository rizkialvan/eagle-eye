# Eagle-Eye

Session-based PPPoE traffic inspector with zero storage.

- Live mode: realtime app ranking per client, 90s window, in-memory only.
- Capture mode: 10-60 minutes, per-app summary + CSV export.
- No packet data is written to disk: sessions live in RAM and die with the tab.

Deploy: copy to the docker host, `docker compose up -d --build`.
