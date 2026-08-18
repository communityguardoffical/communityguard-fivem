# CommunityGuard FiveM

Official public FiveM join-screening resource for CommunityGuard.

## Security model

This resource is **server-only**. It does not contain, request or require a Discord bot token. Do not place Discord bot tokens in FiveM client/shared scripts.

Each community creates its own revocable CommunityGuard API key and stores it as a non-replicated server convar.

## Install

1. Copy `communityguard_fivem` into your FiveM `resources` folder.
2. Create an API key for your server from the CommunityGuard server-owner dashboard.
3. Add the following to `server.cfg`:

```cfg
ensure communityguard_fivem

set communityguard_guild_id "YOUR_DISCORD_GUILD_ID"
set communityguard_api_key "YOUR_COMMUNITYGUARD_API_KEY"
set communityguard_action "deny"
set communityguard_require_discord "true"
set communityguard_fail_open "true"
set communityguard_show_reason "true"
```

Optional API base override:

```cfg
set communityguard_api_base "https://communityguard.co.uk"
```

## Actions

- `deny` — deny joining users when a hard security match is returned.
- `review` — allow the player but log the match for staff review.
- `allow` — allow all players while still performing/logging checks.

## What the API can return

The resource can use CommunityGuard global/local blacklist status, threat-intelligence status, trusted external intelligence matches, reputation, cross-community signals, alt-risk information, and previously recorded network-risk information.

CommunityGuard does **not** receive a Discord user's IP from Discord. VPN/proxy data only exists where CommunityGuard's separate verification flow has produced a result.

## Publishing

This folder contains no live credentials and is safe to publish to a public GitHub repository as-is.
