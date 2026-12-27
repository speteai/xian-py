# Changelog

The headings set the next version, see the
[changelog rules](https://github.com/xian-technology/xian-meta/blob/main/docs/REPO_CONVENTIONS.md#changelog).
Earlier releases are on [GitHub](https://github.com/xian-technology/xian-py/releases).

## Unreleased

## 0.8.3 - 2026-12-25

### Fixed

- `xian-tech-py[compile]` installs together with `xian-tech-contracting` 1.5.0.
  It now uses `xian-tech-compiler-core` 0.4.0, which refuses some contracts that
  it accepted before. See the changelog of that package.
- `send` only pays an address of 64 lowercase hex characters or a deployed
  contract, and raises `ValueError` for anything else. A token sent to a
  mistyped address was lost. `send_tx` still takes any text.
- `propose` and `vote` of a DAO and `unlock` of `con_dao_power` get 250 chi more
  than their simulation (`DAO_CHI_MARGIN`). A vote that turned the result could
  run out of chi.
- `vote` of `validators` and `governance` gets 500 chi more than its simulation
  (`VALIDATOR_VOTE_CHI_MARGIN`). When several validators voted at once, the vote
  that decided ran out of chi and the proposal stayed open. A vote that does not
  decide pays 250 chi for it. Votes to add, remove or slash a member, to change
  the validator policy or, with seven or more validators, to jail a member need
  still more: vote again if one runs out of chi.
- Sending the same transaction again after it ran (same nonce and arguments)
  returns its receipt. It was reported as rejected, although the payment had
  gone through.
- Live events (`watch_live_events`) survive a transaction whose message is larger
  than 4 MiB. The connection dropped before, and the event and those until the
  reconnect were lost.
- `get_balance` of a token that does not exist raises `TokenNotFoundError`. It
  reported an "Unsupported balance type" before.
- `get_balance` returns 0 for an account without an entry in a token that has no
  `balance_of`, or whose `balance_of` returns `None`. When the node is busy or
  unreachable, the error says that and no longer asks whether the token exists.
