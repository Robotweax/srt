# Unreleased development snapshot

Use this reference only for work explicitly pinned to the development tree. The snapshot is `0a68d0bfe94983b0403fd822d22c756206c738bf`. The changelog assigns authenticated Backup groups to unreleased v0.4.0. The private AG1 profile is an experimental, default-off opt-in for synthetic Backup testing on macOS and Linux. [Snapshot changelog][changelog] · [Group scope][groups]

Post-v0.3.7 changes to ACP1, session setup, and pinned-key peer authentication have separate contracts at this commit. ACP1 remains experimental and requires AES-GCM on this snapshot. Pinned-key peer authentication remains experimental and default-off. Evaluate these paths only with compatible development peers and exact build gates. Report their evidence under the development commit. [ACP1 scope][acp1] · [Peer-authentication scope][peer-auth]

[changelog]: https://github.com/Robotweax/transport/blob/0a68d0bfe94983b0403fd822d22c756206c738bf/CHANGELOG.md
[groups]: https://github.com/Robotweax/transport/blob/0a68d0bfe94983b0403fd822d22c756206c738bf/docs/connection-groups.md#experimental-authenticated-backup-members
[acp1]: https://github.com/Robotweax/transport/blob/0a68d0bfe94983b0403fd822d22c756206c738bf/docs/experimental-acp1.md
[peer-auth]: https://github.com/Robotweax/transport/blob/0a68d0bfe94983b0403fd822d22c756206c738bf/docs/peer-authentication.md
