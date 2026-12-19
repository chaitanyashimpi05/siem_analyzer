# Third-party detection rules

The `.yml` files in `web/` and `linux/` are unmodified copies of rules from the
[SigmaHQ rule repository](https://github.com/SigmaHQ/sigma), taken from commit
[`5ba74f214919`](https://github.com/SigmaHQ/sigma/tree/5ba74f214919/rules) of 2026-12-19:

- `web/`   from [`rules/web/webserver_generic`](https://github.com/SigmaHQ/sigma/tree/5ba74f214919/rules/web/webserver_generic)
- `linux/` from [`rules/linux/builtin`](https://github.com/SigmaHQ/sigma/tree/5ba74f214919/rules/linux/builtin)
  (including its `sshd/` and `clamav/` subfolders)

They are licensed under the **Detection Rule License (DRL) 1.1**, included here as
[`LICENSE.DRL-1.1.md`](LICENSE.DRL-1.1.md) and published at
https://github.com/SigmaHQ/Detection-Rule-License. Each rule's authors are named in its
`author` field, and every alert raised by one of these rules credits the rule's authors,
as the license requires.

The rest of this project is not covered by the DRL.

To add your own rules, put more `.yml` files anywhere under `rules/sigma/` and reload
them from the Detection Rules page (or restart the backend).
